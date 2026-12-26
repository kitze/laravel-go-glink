package glink

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
)

const (
	// DefaultBasePath is the default mount prefix for the host app BFF endpoints.
	DefaultBasePath = "/api/glink"
	// DefaultOAuthCookieName is the default HttpOnly cookie storing sealed PKCE/CSRF state.
	DefaultOAuthCookieName = "glink_oauth_state"
	// DefaultUploadQuotaBytes is the default rolling 24h per-user upload quota (250 MiB).
	DefaultUploadQuotaBytes int64 = 250 * 1024 * 1024
	// DefaultUploadQuotaWindow is the default rolling upload quota window (24h).
	DefaultUploadQuotaWindow = 24 * time.Hour

	maxImageUploadBytes int64 = 10 * 1024 * 1024  // 10 MiB
	maxVideoUploadBytes int64 = 100 * 1024 * 1024 // 100 MiB

	oauthRefreshLeeway = 60 * time.Second
	oauthStateTTL      = 10 * time.Minute
	maxMutationItemIDs = 100
)

// Caller represents the authenticated host-application user resolved by
// IdentityResolver or by a glk_desk_ desktop session Bearer token.
type Caller struct {
	UserID        string
	Email         string
	EmailVerified bool
	Name          string
	// IsTokenAuth MUST ONLY be set true when the caller authenticated via
	// explicit non-cookie request headers (e.g. Authorization: Bearer,
	// glk_desk_ session, or desktop license/activation headers)
	// and NEVER via ambient browser cookies. When true, browser-cookie CSRF
	// checks (Origin / Sec-Fetch-Site) are bypassed while all auth, ownership,
	// and rate-limit invariants remain strictly enforced.
	IsTokenAuth bool

	desktopEmailProof string
}

// IdentityResolver authenticates an incoming HTTP request to the host app.
// Return (nil, nil) for unauthenticated requests (yields 401 Unauthorized), or
// a non-nil error for unexpected authentication backend failures.
type IdentityResolver func(r *http.Request) (*Caller, error)

// Config configures the Glink BFF Service and Laravel package.
type Config struct {
	// BaseURL is the Glink server origin (default: "https://glink.so").
	BaseURL string
	// APIKey is the Glink project API key. When empty, the service runs in
	// graceful disabled mode (GET /api/glink/status returns enabled: false).
	APIKey string
	// ProjectID is the Glink project ID used as client_id in OAuth authorize URLs.
	ProjectID string
	// Username is the Glink creator username used for BuildEmbedURL.
	Username string
	// ProjectSlug is the Glink project slug used for BuildEmbedURL.
	ProjectSlug string
	// SourceApp identifies the host application in provenance and claim handoffs.
	SourceApp string

	// EncryptionSecret is used with HKDF-SHA256 + AES-256-GCM to encrypt OAuth
	// tokens at rest, email proofs at rest, and HttpOnly OAuth state cookies.
	EncryptionSecret string
	// PublicBaseURL is the host application's public origin (e.g. "https://app.example.com")
	// used to build OAuth redirect_uri and validate Origin headers on mutating routes.
	// When empty, derived from r.Host (X-Forwarded-* headers are ignored unless
	// TrustProxyHeaders is true).
	PublicBaseURL string
	// TrustProxyHeaders opts into reading X-Forwarded-Host and X-Forwarded-Proto
	// when PublicBaseURL is empty. Leave false unless behind a trusted reverse proxy
	// that strips client-supplied X-Forwarded-* headers.
	TrustProxyHeaders bool
	// DisableCSRFCheck disables CSRF header/origin enforcement on mutating BFF
	// endpoints. Keep false (default) in production; intended only for non-browser tests.
	DisableCSRFCheck bool
	// BasePath is the HTTP route prefix (default: "/api/glink").
	BasePath string
	// OAuthCookieName overrides the HttpOnly OAuth state cookie name
	// (default: "glink_oauth_state").
	OAuthCookieName string
	// SecureCookies forces Secure=true on the OAuth state cookie. Also enabled
	// automatically on HTTPS requests.
	SecureCookies bool

	// CacheTTL controls public project data (categories, changelogs) cache TTL
	// on the default Client (default: 60s; negative disables caching).
	CacheTTL time.Duration
	// StaleWhileRevalidate controls the SWR window on the default Client (default: 5m).
	StaleWhileRevalidate time.Duration

	// UploadQuotaBytes is the rolling per-user upload byte limit (default: 250 MiB).
	UploadQuotaBytes int64
	// UploadQuotaWindow is the rolling upload quota window (default: 24h).
	UploadQuotaWindow time.Duration

	// DisableRoutes prevents Package.Register from auto-mounting HTTP routes.
	DisableRoutes bool

	// EnableDesktopAuth opts into self-service desktop OTP auth endpoints
	// (POST /desktop/auth/start, POST /desktop/auth/confirm, DELETE /desktop/auth)
	// and automatic Authorization: Bearer glk_desk_... session resolution.
	// Defaults to false so web-only apps do not expose unauthenticated desktop OTP routes.
	EnableDesktopAuth bool
	// AllowedDeepLinkSchemes is the strict allowlist of lowercase custom URL
	// schemes (matching ^[a-z][a-z0-9+.-]{0,31}$, e.g. "myapp") accepted by
	// POST /desktop/oauth/start.
	AllowedDeepLinkSchemes []string
	// DesktopSessionTTL is the sliding lifetime for minted glk_desk_ desktop
	// sessions (default: 30 days).
	DesktopSessionTTL time.Duration
	// DesktopSessionMaxTTL is the absolute maximum lifetime for minted glk_desk_
	// desktop sessions (default: 90 days). Sliding refreshes never extend a
	// session past CreatedAt + DesktopSessionMaxTTL.
	DesktopSessionMaxTTL time.Duration
	// OwnerScope is an optional namespace prefix (e.g. "acme/myapp:") prepended
	// to store owner IDs so multiple apps sharing one PostgreSQL database never
	// collide item states, account links, desktop sessions, desktop OAuth states,
	// or upload quotas.
	OwnerScope string
	// CORSAllowedOrigins is an optional allowlist of origins reflected by
	// CORSMiddleware and ServeHTTP.
	CORSAllowedOrigins []string
	// CORSAllowedHeaders is an optional list of additional request header names
	// merged with the default CORS allowlist (Authorization, Content-Type,
	// X-Requested-With, X-Glink-Poll-Token).
	CORSAllowedHeaders []string
	// AllowDesktopCORS reflects Electron / desktop webview origins (app://,
	// file://, localhost / 127.0.0.1 / [::1]) without setting
	// Access-Control-Allow-Credentials.
	AllowDesktopCORS bool

	// HTTPClient optionally overrides the *http.Client used by the default Client.
	HTTPClient *http.Client
	// Client optionally overrides the Glink External API client.
	Client *Client
	// Store persists host-app state (defaults to NewMemoryStore() if nil).
	Store Store
	// ResolveIdentity authenticates incoming BFF HTTP requests.
	ResolveIdentity IdentityResolver
	// OnError optionally receives non-fatal internal errors that occur after an
	// upstream mutation or HTTP response status has already been committed (e.g.
	// failed best-effort read-state updates, failed upload quota refunds, or
	// response encoding/write errors).
	OnError func(op string, err error)
	// Now optionally overrides the clock (primarily for tests).
	Now func() time.Time
}

// Service implements the host-app Glink BFF logic and HTTP handlers.
type Service struct {
	cfg                    Config
	client                 *Client
	store                  Store
	crypto                 *Crypto
	now                    func() time.Time
	enabled                bool
	allowedDeepLinkSchemes map[string]struct{}
	corsAllowedOrigins     []string
	corsAllowedHeaders     string
	desktopLimiter         *desktopOTPLimiter
	newsletterLimiter      *newsletterLimiter

	// Fixed-size striped mutex table bounding memory while serializing per-owner
	// OAuth refresh token rotations.
	refreshLocks [256]sync.Mutex
}

// NewService constructs a configured Glink BFF Service.
func NewService(cfg Config) (*Service, error) {
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if cfg.BaseURL == "" {
		cfg.BaseURL = DefaultBaseURL
	}
	cfg.APIKey = strings.TrimSpace(cfg.APIKey)
	cfg.ProjectID = strings.TrimSpace(cfg.ProjectID)
	cfg.Username = strings.TrimSpace(cfg.Username)
	cfg.ProjectSlug = strings.TrimSpace(cfg.ProjectSlug)
	cfg.SourceApp = strings.TrimSpace(cfg.SourceApp)
	cfg.PublicBaseURL = strings.TrimRight(strings.TrimSpace(cfg.PublicBaseURL), "/")
	cfg.BasePath = normalizeRoutePath(cfg.BasePath, DefaultBasePath)
	if strings.TrimSpace(cfg.OAuthCookieName) == "" {
		cfg.OAuthCookieName = DefaultOAuthCookieName
	}
	if cfg.UploadQuotaBytes <= 0 {
		cfg.UploadQuotaBytes = DefaultUploadQuotaBytes
	}
	if cfg.UploadQuotaWindow <= 0 {
		cfg.UploadQuotaWindow = DefaultUploadQuotaWindow
	}
	if cfg.DesktopSessionTTL <= 0 {
		cfg.DesktopSessionTTL = DefaultDesktopSessionTTL
	}
	if cfg.DesktopSessionMaxTTL <= 0 {
		cfg.DesktopSessionMaxTTL = DefaultDesktopSessionMaxTTL
	}
	cfg.OwnerScope = strings.TrimSpace(cfg.OwnerScope)

	allowedSchemes := make(map[string]struct{}, len(cfg.AllowedDeepLinkSchemes))
	for _, raw := range cfg.AllowedDeepLinkSchemes {
		scheme := strings.TrimSpace(raw)
		if scheme == "" {
			continue
		}
		if !isSafeDeepLinkScheme(scheme) {
			return nil, fmt.Errorf("glink: invalid or disallowed deep link scheme %q", raw)
		}
		allowedSchemes[scheme] = struct{}{}
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	var cryptoHelper *Crypto
	if strings.TrimSpace(cfg.EncryptionSecret) != "" {
		var err error
		cryptoHelper, err = NewCrypto(cfg.EncryptionSecret)
		if err != nil {
			return nil, err
		}
	}

	store := cfg.Store
	if store == nil {
		mem := NewMemoryStore()
		mem.Now = nowFn
		store = mem
	}

	client := cfg.Client
	if client == nil {
		client = NewClient(ClientConfig{
			BaseURL:              cfg.BaseURL,
			APIKey:               cfg.APIKey,
			HTTPClient:           cfg.HTTPClient,
			CacheTTL:             cfg.CacheTTL,
			StaleWhileRevalidate: cfg.StaleWhileRevalidate,
			Now:                  nowFn,
		})
	}

	enabled := client != nil && client.apiKey != ""

	return &Service{
		cfg:                    cfg,
		client:                 client,
		store:                  store,
		crypto:                 cryptoHelper,
		now:                    nowFn,
		enabled:                enabled,
		allowedDeepLinkSchemes: allowedSchemes,
		corsAllowedOrigins:     normalizeAllowedOrigins(cfg.CORSAllowedOrigins),
		corsAllowedHeaders:     buildCORSAllowedHeaders(cfg.CORSAllowedHeaders),
		desktopLimiter:         newDesktopOTPLimiter(),
		newsletterLimiter:      newNewsletterLimiter(),
	}, nil
}

// Package integrates Glink into a Laravel for Go v0.2.0 application.
type Package struct {
	configure []func(cfg *Config)
	service   *Service
}

// New creates a Laravel for Go package for Glink.
func New(configure ...func(cfg *Config)) *Package {
	return &Package{configure: configure}
}

// Service returns the initialized *Service after Register has run.
func (p *Package) Service() *Service {
	return p.service
}

// Register initializes *Service from environment variables and configure callbacks,
// registers it in the Laravel DI container, and mounts /api/glink/* routes.
func (p *Package) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := Config{
		BaseURL:           env.String("GLINK_BASE_URL", DefaultBaseURL),
		APIKey:            env.String("GLINK_API_KEY", ""),
		ProjectID:         env.String("GLINK_PROJECT_ID", ""),
		Username:          env.String("GLINK_USERNAME", ""),
		ProjectSlug:       env.String("GLINK_PROJECT_SLUG", ""),
		SourceApp:         env.String("GLINK_SOURCE_APP", ""),
		EncryptionSecret:  env.String("GLINK_ENCRYPTION_SECRET", ""),
		PublicBaseURL:     env.String("GLINK_PUBLIC_BASE_URL", ""),
		TrustProxyHeaders: env.Bool("GLINK_TRUST_PROXY_HEADERS", false),
		BasePath:          env.String("GLINK_BASE_PATH", DefaultBasePath),
		SecureCookies:     env.Bool("GLINK_SECURE_COOKIES", false),
		EnableDesktopAuth: env.Bool("GLINK_ENABLE_DESKTOP_AUTH", false),
		OwnerScope:        env.String("GLINK_OWNER_SCOPE", ""),
		AllowDesktopCORS:  env.Bool("GLINK_ALLOW_DESKTOP_CORS", false),
	}
	if rawSchemes := strings.TrimSpace(env.String("GLINK_ALLOWED_DEEP_LINK_SCHEMES", "")); rawSchemes != "" {
		for _, part := range strings.Split(rawSchemes, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				cfg.AllowedDeepLinkSchemes = append(cfg.AllowedDeepLinkSchemes, trimmed)
			}
		}
	}
	if rawHeaders := strings.TrimSpace(env.String("GLINK_CORS_ALLOWED_HEADERS", "")); rawHeaders != "" {
		for _, part := range strings.Split(rawHeaders, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				cfg.CORSAllowedHeaders = append(cfg.CORSAllowedHeaders, trimmed)
			}
		}
	}
	for _, fn := range p.configure {
		if fn != nil {
			fn(&cfg)
		}
	}

	svc, err := NewService(cfg)
	if err != nil {
		return err
	}
	p.service = svc
	app.Services(svc)

	if !cfg.DisableRoutes {
		app.Bare(func(route *routing.Router, _ *config.Config) {
			Mount(route, svc)
		})
	}
	return nil
}

// From retrieves the registered *Service from a Laravel context.
func From(ctx context.Context) *Service {
	return laravel.ServicesOf[*Service](ctx)
}

// Enabled reports whether a Glink API key is configured.
func (s *Service) Enabled() bool {
	return s != nil && s.enabled
}

// Client returns the underlying Glink External API client.
func (s *Service) Client() *Client {
	return s.client
}

// Store returns the configured host-app Store.
func (s *Service) Store() Store {
	return s.store
}

// BasePath returns the configured BFF route prefix (default "/api/glink").
func (s *Service) BasePath() string {
	return s.cfg.BasePath
}

// OwnerScope returns the configured Store owner namespace prefix, if any.
func (s *Service) OwnerScope() string {
	return s.cfg.OwnerScope
}

func (s *Service) scopedOwnerID(ownerID string) string {
	ownerID = strings.TrimSpace(ownerID)
	if ownerID == "" {
		return ""
	}
	if s.cfg.OwnerScope == "" {
		return ownerID
	}
	return s.cfg.OwnerScope + ownerID
}

type reportingAuth struct {
	email              string
	emailVerified      bool
	emailVerifiedByApp bool
	callOpts           []CallOption
	account            *GlinkAccountProfile
}

func fnv32a(s string) uint32 {
	var h uint32 = 2166136261
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= 16777619
	}
	return h
}

func (s *Service) getRefreshLock(ownerID string) *sync.Mutex {
	return &s.refreshLocks[fnv32a(ownerID)&255]
}

// resolveLinkedAccount loads the user's linked Glink OAuth account, automatically
// refreshing and persisting rotated tokens when expiring within 60s.
func (s *Service) resolveLinkedAccount(ctx context.Context, ownerID string) (*AccountLink, string, error) {
	link, err := s.store.GetAccountLink(ctx, ownerID)
	if err != nil || link == nil {
		return nil, "", err
	}
	if s.crypto == nil {
		return nil, "", NewError(http.StatusServiceUnavailable, "ENCRYPTION_UNCONFIGURED", "Glink encryption secret is not configured")
	}

	now := s.now().UTC()
	if !link.TokenExpiresAt.Before(now.Add(oauthRefreshLeeway)) {
		accessToken, err := s.crypto.DecryptOAuthToken(ownerID, link.AccessTokenEnc)
		if err != nil {
			return nil, "", NewError(http.StatusInternalServerError, "TOKEN_DECRYPT_FAILED", "Failed to decrypt stored Glink OAuth token")
		}
		return link, accessToken, nil
	}

	// Token is expiring within 60s or expired — serialize refresh per owner to
	// avoid refresh-token rotation collisions.
	mu := s.getRefreshLock(ownerID)
	mu.Lock()
	defer mu.Unlock()

	// Re-read after acquiring lock in case another request already refreshed it.
	link, err = s.store.GetAccountLink(ctx, ownerID)
	if err != nil || link == nil {
		return nil, "", err
	}
	now = s.now().UTC()
	if !link.TokenExpiresAt.Before(now.Add(oauthRefreshLeeway)) {
		accessToken, err := s.crypto.DecryptOAuthToken(ownerID, link.AccessTokenEnc)
		if err != nil {
			return nil, "", NewError(http.StatusInternalServerError, "TOKEN_DECRYPT_FAILED", "Failed to decrypt stored Glink OAuth token")
		}
		return link, accessToken, nil
	}

	refreshToken, err := s.crypto.DecryptOAuthToken(ownerID, link.RefreshTokenEnc)
	if err != nil || strings.TrimSpace(refreshToken) == "" {
		return nil, "", NewError(http.StatusUnauthorized, "GLINK_TOKEN_EXPIRED", "Linked Glink session expired; please reconnect")
	}

	tokResp, err := s.client.ExchangeOAuthToken(ctx, OAuthTokenRequest{
		GrantType:    "refresh_token",
		RefreshToken: refreshToken,
	})
	if err != nil {
		// If Glink rejected the refresh token as invalid/revoked (400/401), remove
		// the dead account link so subsequent /status calls don't keep failing.
		var ge *GlinkError
		if errors.As(err, &ge) && (ge.Status == http.StatusBadRequest || ge.Status == http.StatusUnauthorized) {
			delCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = s.store.DeleteAccountLink(delCtx, ownerID)
		}
		return nil, "", err
	}

	newAccessEnc, err := s.crypto.EncryptOAuthToken(ownerID, tokResp.AccessToken)
	if err != nil {
		return nil, "", err
	}
	nextRefresh := strings.TrimSpace(tokResp.RefreshToken)
	if nextRefresh == "" {
		nextRefresh = refreshToken
	}
	newRefreshEnc, err := s.crypto.EncryptOAuthToken(ownerID, nextRefresh)
	if err != nil {
		return nil, "", err
	}

	expiresIn := tokResp.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = 3600
	}

	updated := *link
	updated.AccessTokenEnc = newAccessEnc
	updated.RefreshTokenEnc = newRefreshEnc
	updated.TokenExpiresAt = now.Add(time.Duration(expiresIn) * time.Second)
	updated.UpdatedAt = now
	if tokResp.User.ID != "" {
		updated.GlinkUserID = tokResp.User.ID
	}
	if tokResp.User.Username != "" {
		updated.GlinkUsername = tokResp.User.Username
	}
	if tokResp.User.Name != "" {
		updated.GlinkName = tokResp.User.Name
	}
	if tokResp.User.Email != "" {
		updated.GlinkEmail = normalizeEmail(tokResp.User.Email)
	}
	if tokResp.User.AvatarURL != nil {
		updated.GlinkAvatarURL = *tokResp.User.AvatarURL
	}

	if err := s.store.UpsertAccountLink(ctx, updated); err != nil {
		return nil, "", err
	}
	return &updated, tokResp.AccessToken, nil
}

func accountProfileFromLink(link *AccountLink) *GlinkAccountProfile {
	if link == nil {
		return nil
	}
	var avatar *string
	if strings.TrimSpace(link.GlinkAvatarURL) != "" {
		v := link.GlinkAvatarURL
		avatar = &v
	}
	linkedAt := link.LinkedAt.UTC()
	return &GlinkAccountProfile{
		ID:            link.GlinkUserID,
		Name:          link.GlinkName,
		Username:      link.GlinkUsername,
		Email:         link.GlinkEmail,
		EmailVerified: true,
		AvatarURL:     avatar,
		LinkedAt:      &linkedAt,
	}
}

// resolveReportingAuth resolves the caller's verified identity without ever
// trusting browser-supplied email fields.
func (s *Service) resolveReportingAuth(ctx context.Context, caller *Caller, inlineEmailProof string, allowUnverified bool) (*reportingAuth, error) {
	if caller == nil || strings.TrimSpace(caller.UserID) == "" {
		return nil, NewError(http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
	}
	ownerID := s.scopedOwnerID(caller.UserID)

	// (a) Linked Glink OAuth account takes precedence.
	link, accessToken, err := s.resolveLinkedAccount(ctx, ownerID)
	if err != nil {
		// In soft status checks, if the linked token is invalid/revoked (401/400),
		// degrade cleanly instead of breaking the whole status endpoint.
		var ge *GlinkError
		if allowUnverified && errors.As(err, &ge) && (ge.Status == http.StatusUnauthorized || ge.Status == http.StatusBadRequest) {
			link = nil
			accessToken = ""
		} else {
			return nil, err
		}
	}
	if link != nil && accessToken != "" {
		return &reportingAuth{
			email:         normalizeEmail(link.GlinkEmail),
			emailVerified: true,
			callOpts:      []CallOption{WithBearerToken(accessToken)},
			account:       accountProfileFromLink(link),
		}, nil
	}

	callerEmail := normalizeEmail(caller.Email)

	// (b) Host app verified email (or active desktop OTP session; attach unexpired
	// desktop emailProof when present so Glink also verifies challenge provenance).
	if caller.EmailVerified && callerEmail != "" {
		var opts []CallOption
		if caller.desktopEmailProof != "" {
			opts = append(opts, WithEmailProof(caller.desktopEmailProof))
		}
		return &reportingAuth{
			email:              callerEmail,
			emailVerified:      true,
			emailVerifiedByApp: true,
			callOpts:           opts,
		}, nil
	}

	// (c) Server-stored email OTP proof from /api/glink/verify/confirm.
	if s.crypto != nil && callerEmail != "" {
		rec, err := s.store.GetEmailProof(ctx, ownerID)
		if err != nil {
			return nil, err
		}
		if rec != nil && rec.ExpiresAt.After(s.now().UTC()) {
			proofEmail := normalizeEmail(rec.Email)
			if proofEmail == callerEmail {
				if proofPlain, err := s.crypto.DecryptEmailProof(ownerID, rec.ProofEnc); err == nil && strings.TrimSpace(proofPlain) != "" {
					return &reportingAuth{
						email:         proofEmail,
						emailVerified: true,
						callOpts:      []CallOption{WithEmailProof(proofPlain)},
					}, nil
				}
			}
		}
	}

	// (d) Inline email proof forwarded on submit/upload (still bound to caller.Email).
	if trimmedProof := strings.TrimSpace(inlineEmailProof); trimmedProof != "" && callerEmail != "" {
		return &reportingAuth{
			email:         callerEmail,
			emailVerified: true,
			callOpts:      []CallOption{WithEmailProof(trimmedProof)},
		}, nil
	}

	if allowUnverified {
		return &reportingAuth{
			email:         callerEmail,
			emailVerified: false,
		}, nil
	}
	return nil, NewError(http.StatusForbidden, "EMAIL_NOT_VERIFIED", "Email verification is required before reporting or viewing private requests")
}

// GetStatus returns the caller's Glink integration status, unread/unseen counts,
// linked Glink account, and project categories. Changelog counts use the
// project's default visibility; use GetStatusWithOptions to scope them.
func (s *Service) GetStatus(ctx context.Context, caller *Caller) (*StatusResponse, error) {
	return s.GetStatusWithOptions(ctx, caller, ChangelogFilter{})
}

// GetStatusWithOptions is GetStatus with changelog counts scoped by release
// channel, app slug, and visibility mode ("cumulative" | "exact"). Request
// counts are never affected by the filter. opts.Limit is ignored: counts always
// cover the latest 100 matching changelogs.
func (s *Service) GetStatusWithOptions(ctx context.Context, caller *Caller, opts ChangelogFilter) (*StatusResponse, error) {
	if caller == nil || strings.TrimSpace(caller.UserID) == "" {
		return nil, NewError(http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
	}
	opts.Limit = defaultChangelogFetchLimit
	filter, err := validateChangelogFilter(opts)
	if err != nil {
		return nil, err
	}

	if !s.Enabled() {
		return &StatusResponse{
			Enabled:        false,
			EmailVerified:  caller.EmailVerified,
			CanReport:      false,
			ReportingEmail: normalizeEmail(caller.Email),
			GlinkAccount:   nil,
			Categories:     []Category{},
		}, nil
	}

	auth, err := s.resolveReportingAuth(ctx, caller, "", true)
	if err != nil {
		return nil, err
	}

	categories, err := s.client.ListCategories(ctx)
	if err != nil {
		return nil, err
	}
	if categories == nil {
		categories = []Category{}
	}

	// Reuse the changelogs endpoint's own counting so badges cannot drift apart.
	changelogs, err := s.ListChangelogsWithOptions(ctx, caller, filter)
	if err != nil {
		return nil, err
	}

	unreadRequests := 0
	if auth.emailVerified && auth.email != "" {
		reqs, err := s.client.ListRequests(ctx, auth.email, "all", auth.callOpts...)
		if err != nil {
			return nil, err
		}
		reqIDs := make([]string, len(reqs))
		for i, item := range reqs {
			reqIDs[i] = item.ID
		}
		reqStates, err := getItemStatesBatched(ctx, s.store, s.scopedOwnerID(caller.UserID), ItemKindRequest, reqIDs)
		if err != nil {
			return nil, err
		}
		for _, item := range reqs {
			st := reqStates[item.ID]
			if isRequestUnread(item.LastOwnerActivityAt, st.ReadAt) {
				unreadRequests++
			}
		}
	}

	return &StatusResponse{
		Enabled:          true,
		EmailVerified:    auth.emailVerified,
		CanReport:        auth.emailVerified && auth.email != "",
		ReportingEmail:   auth.email,
		GlinkAccount:     auth.account,
		UnreadChangelogs: changelogs.UnreadCount,
		UnseenChangelogs: changelogs.UnseenCount,
		UnreadRequests:   unreadRequests,
		TotalUnread:      changelogs.UnreadCount + unreadRequests,
		Categories:       categories,
	}, nil
}

// ListChangelogs fetches public changelogs annotated with per-user seen/read state.
func (s *Service) ListChangelogs(ctx context.Context, caller *Caller, limit int) (*ChangelogsResponse, error) {
	return s.ListChangelogsWithOptions(ctx, caller, ChangelogFilter{Limit: limit})
}

// ListChangelogsWithOptions fetches public changelogs scoped by release channel,
// app slug, visibility mode ("cumulative" | "exact"), and limit, annotated with
// per-user seen/read state.
func (s *Service) ListChangelogsWithOptions(ctx context.Context, caller *Caller, opts ChangelogFilter) (*ChangelogsResponse, error) {
	if err := s.requireEnabled(); err != nil {
		return nil, err
	}
	if caller == nil || strings.TrimSpace(caller.UserID) == "" {
		return nil, NewError(http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
	}

	items, err := s.client.ListChangelogsWithOptions(ctx, opts)
	if err != nil {
		return nil, err
	}

	ids := make([]string, len(items))
	for i, ch := range items {
		ids[i] = ch.ID
	}
	states, err := getItemStatesBatched(ctx, s.store, s.scopedOwnerID(caller.UserID), ItemKindChangelog, ids)
	if err != nil {
		return nil, err
	}

	out := make([]ChangelogWithState, len(items))
	unseenCount := 0
	unreadCount := 0
	for i, ch := range items {
		st := states[ch.ID]
		seen := st.SeenAt != nil
		read := st.ReadAt != nil
		if !seen {
			unseenCount++
		}
		if !read {
			unreadCount++
		}
		out[i] = ChangelogWithState{
			Changelog: ch,
			Seen:      seen,
			SeenAt:    cloneTimePtr(st.SeenAt),
			Read:      read,
			ReadAt:    cloneTimePtr(st.ReadAt),
		}
	}

	return &ChangelogsResponse{
		Changelogs:  out,
		UnseenCount: unseenCount,
		UnreadCount: unreadCount,
	}, nil
}

// SubscribeNewsletter validates input, applies local IP/email rate limiting, and
// forwards { email, firstName, honeypot } to Glink's public newsletter endpoint
// scoped strictly to this Service's configured project (never trusting client-supplied
// username or projectSlug overrides).
func (s *Service) SubscribeNewsletter(ctx context.Context, clientIP string, in NewsletterSubscribeInput) (*NewsletterSubscribeResponse, time.Duration, error) {
	if s == nil || s.client == nil {
		return nil, 0, NewError(http.StatusServiceUnavailable, "GLINK_UNAVAILABLE", "Glink service is not initialized")
	}
	username := strings.TrimSpace(s.cfg.Username)
	projectSlug := strings.TrimSpace(s.cfg.ProjectSlug)
	if username == "" || projectSlug == "" {
		ctxUser, ctxSlug := mountedProjectFromContext(ctx)
		if username == "" {
			username = ctxUser
		}
		if projectSlug == "" {
			projectSlug = ctxSlug
		}
	}
	if username == "" || projectSlug == "" {
		return nil, 0, NewError(http.StatusServiceUnavailable, "NEWSLETTER_UNCONFIGURED", "Glink username and projectSlug must be configured for newsletter subscriptions")
	}

	email := normalizeEmail(in.Email)
	if !isValidEmail(email) {
		return nil, 0, NewError(http.StatusBadRequest, "INVALID_EMAIL", "A valid email address is required")
	}

	if retryAfter, ok := s.newsletterLimiter.allow(clientIP, email, s.now().UTC()); !ok {
		return nil, retryAfter, NewError(http.StatusTooManyRequests, "RATE_LIMITED", "Too many subscription requests; please wait before retrying")
	}

	resp, err := s.client.SubscribeNewsletter(ctx, NewsletterSubscribeInput{
		Username:    username,
		ProjectSlug: projectSlug,
		Email:       email,
		FirstName:   in.FirstName,
		Honeypot:    in.Honeypot,
	})
	if err != nil {
		return nil, 0, err
	}
	return resp, 0, nil
}

// MarkChangelogsSeen marks changelogs seen_at ONLY (does NOT clear read/unread badge).
// When ids is empty, marks all current public changelogs (up to 100) seen.
func (s *Service) MarkChangelogsSeen(ctx context.Context, caller *Caller, ids []string) (int, error) {
	if err := s.requireEnabled(); err != nil {
		return 0, err
	}
	if caller == nil || strings.TrimSpace(caller.UserID) == "" {
		return 0, NewError(http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
	}
	targetIDs, err := s.resolveChangelogIDs(ctx, ids)
	if err != nil {
		return 0, err
	}
	return s.store.MarkSeen(ctx, s.scopedOwnerID(caller.UserID), ItemKindChangelog, targetIDs, s.now().UTC())
}

// MarkChangelogsRead marks changelogs read_at AND seen_at (clears unread badge).
// When ids is empty, marks all current public changelogs (up to 100) read.
func (s *Service) MarkChangelogsRead(ctx context.Context, caller *Caller, ids []string) (int, error) {
	if err := s.requireEnabled(); err != nil {
		return 0, err
	}
	if caller == nil || strings.TrimSpace(caller.UserID) == "" {
		return 0, NewError(http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
	}
	targetIDs, err := s.resolveChangelogIDs(ctx, ids)
	if err != nil {
		return 0, err
	}
	return s.store.MarkRead(ctx, s.scopedOwnerID(caller.UserID), ItemKindChangelog, targetIDs, s.now().UTC())
}

// MarkChangelogsUnread clears read_at for the supplied changelog IDs.
func (s *Service) MarkChangelogsUnread(ctx context.Context, caller *Caller, ids []string) (int, error) {
	if err := s.requireEnabled(); err != nil {
		return 0, err
	}
	if caller == nil || strings.TrimSpace(caller.UserID) == "" {
		return 0, NewError(http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
	}
	if len(ids) > maxMutationItemIDs {
		return 0, NewError(http.StatusBadRequest, "TOO_MANY_IDS", "At most 100 ids are allowed per request")
	}
	clean := dedupeNonEmptyIDs(ids)
	if len(clean) == 0 {
		return 0, NewError(http.StatusBadRequest, "INVALID_IDS", "At least one changelog id is required")
	}
	for _, id := range clean {
		if err := validateRequestID(id); err != nil {
			return 0, NewError(http.StatusBadRequest, "INVALID_IDS", "Invalid changelog id")
		}
	}
	return s.store.MarkUnread(ctx, s.scopedOwnerID(caller.UserID), ItemKindChangelog, clean, s.now().UTC())
}

func (s *Service) resolveChangelogIDs(ctx context.Context, ids []string) ([]string, error) {
	if len(ids) > maxMutationItemIDs {
		return nil, NewError(http.StatusBadRequest, "TOO_MANY_IDS", "At most 100 ids are allowed per request")
	}
	clean := dedupeNonEmptyIDs(ids)
	if len(ids) > 0 && len(clean) == 0 {
		return nil, NewError(http.StatusBadRequest, "INVALID_IDS", "At least one valid changelog id is required")
	}
	if len(clean) > 0 {
		for _, id := range clean {
			if err := validateRequestID(id); err != nil {
				return nil, NewError(http.StatusBadRequest, "INVALID_IDS", "Invalid changelog id")
			}
		}
		return clean, nil
	}
	items, err := s.client.ListChangelogs(ctx, defaultChangelogFetchLimit)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(items))
	for i, ch := range items {
		out[i] = ch.ID
	}
	return out, nil
}

// ListRequests lists the caller's private requests annotated with seen/read/unread state.
func (s *Service) ListRequests(ctx context.Context, caller *Caller, status string) (*RequestsResponse, error) {
	if err := s.requireEnabled(); err != nil {
		return nil, err
	}
	auth, err := s.resolveReportingAuth(ctx, caller, "", false)
	if err != nil {
		return nil, err
	}

	status = strings.ToLower(strings.TrimSpace(status))
	if status == "" {
		status = "all"
	}
	if status != "open" && status != "closed" && status != "all" {
		return nil, NewError(http.StatusBadRequest, "INVALID_STATUS", "status must be open, closed, or all")
	}

	items, err := s.client.ListRequests(ctx, auth.email, status, auth.callOpts...)
	if err != nil {
		return nil, err
	}

	ids := make([]string, len(items))
	for i, item := range items {
		ids[i] = item.ID
	}
	states, err := getItemStatesBatched(ctx, s.store, s.scopedOwnerID(caller.UserID), ItemKindRequest, ids)
	if err != nil {
		return nil, err
	}

	out := make([]RequestListItemWithState, len(items))
	unreadCount := 0
	for i, item := range items {
		st := states[item.ID]
		unread := isRequestUnread(item.LastOwnerActivityAt, st.ReadAt)
		var reason *string
		if unread && item.LastOwnerActivityKind != nil {
			v := *item.LastOwnerActivityKind
			reason = &v
		}
		if unread {
			unreadCount++
		}
		out[i] = RequestListItemWithState{
			RequestListItem: item,
			Seen:            st.SeenAt != nil,
			SeenAt:          cloneTimePtr(st.SeenAt),
			Read:            st.ReadAt != nil,
			ReadAt:          cloneTimePtr(st.ReadAt),
			Unread:          unread,
			UnreadReason:    reason,
		}
	}

	return &RequestsResponse{
		Requests:    out,
		UnreadCount: unreadCount,
	}, nil
}

// SubmitRequestInput is the BFF input for POST /api/glink/requests.
// Note: Email is intentionally absent — never accepted from the browser.
type SubmitRequestInput struct {
	Title      string         `json:"title"`
	Content    string         `json:"content"`
	CategoryID string         `json:"categoryId,omitempty"`
	ImageIDs   []string       `json:"imageIds,omitempty"`
	Meta       map[string]any `json:"meta,omitempty"`
	EmailProof string         `json:"emailProof,omitempty"`
}

// CreateRequest submits a private request on behalf of caller and marks the
// creator's initial state read.
func (s *Service) CreateRequest(ctx context.Context, caller *Caller, in SubmitRequestInput) (*CreatedRequest, error) {
	if err := s.requireEnabled(); err != nil {
		return nil, err
	}
	title := strings.TrimSpace(in.Title)
	content := strings.TrimSpace(in.Content)
	if title == "" {
		return nil, NewError(http.StatusBadRequest, "TITLE_REQUIRED", "title is required")
	}
	if content == "" {
		return nil, NewError(http.StatusBadRequest, "CONTENT_REQUIRED", "content is required")
	}

	auth, err := s.resolveReportingAuth(ctx, caller, in.EmailProof, false)
	if err != nil {
		return nil, err
	}

	created, err := s.client.CreateRequest(ctx, CreateRequestInput{
		Title:              title,
		Content:            content,
		GuestEmail:         auth.email,
		CategoryID:         strings.TrimSpace(in.CategoryID),
		ImageIDs:           in.ImageIDs,
		Meta:               in.Meta,
		EmailVerifiedByApp: auth.emailVerifiedByApp,
		SourceApp:          s.cfg.SourceApp,
		ExternalUserID:     caller.UserID,
	}, auth.callOpts...)
	if err != nil {
		return nil, err
	}

	// Auto-mark creator's initial state read so their own newly created request
	// is never flagged unread.
	s.markRequestReadBestEffort(ctx, s.scopedOwnerID(caller.UserID), created.ID, s.now().UTC())
	return created, nil
}

// GetThread loads a full request thread, marks seen_at = now (and read_at = now
// when markRead is true), and annotates seen/read/unread state.
func (s *Service) GetThread(ctx context.Context, caller *Caller, id string, markRead bool) (*ThreadWithState, error) {
	if err := s.requireEnabled(); err != nil {
		return nil, err
	}
	auth, err := s.resolveReportingAuth(ctx, caller, "", false)
	if err != nil {
		return nil, err
	}

	thread, err := s.client.GetThread(ctx, id, auth.email, auth.callOpts...)
	if err != nil {
		return nil, err
	}

	ownerID := s.scopedOwnerID(caller.UserID)
	now := s.now().UTC()
	if markRead {
		if _, err := s.store.MarkRead(ctx, ownerID, ItemKindRequest, []string{thread.ID}, now); err != nil {
			return nil, err
		}
	} else {
		if _, err := s.store.MarkSeen(ctx, ownerID, ItemKindRequest, []string{thread.ID}, now); err != nil {
			return nil, err
		}
	}

	states, err := s.store.GetItemStates(ctx, ownerID, ItemKindRequest, []string{thread.ID})
	if err != nil {
		return nil, err
	}
	st := states[thread.ID]

	lastOwnerAt, lastOwnerKind := computeThreadOwnerActivity(thread)
	unread := isRequestUnread(lastOwnerAt, st.ReadAt)
	var reason *string
	if unread && lastOwnerKind != nil {
		v := *lastOwnerKind
		reason = &v
	}

	return &ThreadWithState{
		Thread:       *thread,
		Seen:         st.SeenAt != nil,
		SeenAt:       cloneTimePtr(st.SeenAt),
		Read:         st.ReadAt != nil,
		ReadAt:       cloneTimePtr(st.ReadAt),
		Unread:       unread,
		UnreadReason: reason,
	}, nil
}

// MarkRequestRead marks a request thread read_at = now and seen_at = now (preserving first seen_at).
func (s *Service) MarkRequestRead(ctx context.Context, caller *Caller, id string) error {
	if err := s.requireEnabled(); err != nil {
		return err
	}
	if caller == nil || strings.TrimSpace(caller.UserID) == "" {
		return NewError(http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
	}
	if err := validateRequestID(id); err != nil {
		return err
	}
	_, err := s.store.MarkRead(ctx, s.scopedOwnerID(caller.UserID), ItemKindRequest, []string{id}, s.now().UTC())
	return err
}

// MarkRequestUnread clears read_at on a request thread.
func (s *Service) MarkRequestUnread(ctx context.Context, caller *Caller, id string) error {
	if err := s.requireEnabled(); err != nil {
		return err
	}
	if caller == nil || strings.TrimSpace(caller.UserID) == "" {
		return NewError(http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
	}
	if err := validateRequestID(id); err != nil {
		return err
	}
	_, err := s.store.MarkUnread(ctx, s.scopedOwnerID(caller.UserID), ItemKindRequest, []string{id}, s.now().UTC())
	return err
}

// PostCommentInput is the BFF input for POST /api/glink/requests/{id}/comments.
type PostCommentInput struct {
	Text     string   `json:"text"`
	ImageIDs []string `json:"imageIds,omitempty"`
}

// CreateComment posts a comment on a request thread and marks it read for caller.
func (s *Service) CreateComment(ctx context.Context, caller *Caller, requestID string, in PostCommentInput) (*Comment, error) {
	if err := s.requireEnabled(); err != nil {
		return nil, err
	}
	text := strings.TrimSpace(in.Text)
	if text == "" {
		return nil, NewError(http.StatusBadRequest, "TEXT_REQUIRED", "comment text is required")
	}
	if utf8.RuneCountInString(text) > 50000 {
		return nil, NewError(http.StatusBadRequest, "TEXT_TOO_LONG", "comment text exceeds 50000 characters")
	}
	if len(in.ImageIDs) > 20 {
		return nil, NewError(http.StatusBadRequest, "TOO_MANY_IMAGES", "at most 20 images are allowed per comment")
	}

	auth, err := s.resolveReportingAuth(ctx, caller, "", false)
	if err != nil {
		return nil, err
	}

	comment, err := s.client.CreateComment(ctx, requestID, CreateCommentInput{
		Email:    auth.email,
		Text:     text,
		ImageIDs: in.ImageIDs,
	}, auth.callOpts...)
	if err != nil {
		return nil, err
	}

	s.markRequestReadBestEffort(ctx, s.scopedOwnerID(caller.UserID), requestID, s.now().UTC())
	return comment, nil
}

// CloseRequest closes a caller's request thread.
func (s *Service) CloseRequest(ctx context.Context, caller *Caller, requestID string) (*CloseReopenResponse, error) {
	if err := s.requireEnabled(); err != nil {
		return nil, err
	}
	auth, err := s.resolveReportingAuth(ctx, caller, "", false)
	if err != nil {
		return nil, err
	}
	return s.client.CloseRequest(ctx, requestID, auth.email, auth.callOpts...)
}

// ReopenRequest reopens a caller's request thread.
func (s *Service) ReopenRequest(ctx context.Context, caller *Caller, requestID string) (*CloseReopenResponse, error) {
	if err := s.requireEnabled(); err != nil {
		return nil, err
	}
	auth, err := s.resolveReportingAuth(ctx, caller, "", false)
	if err != nil {
		return nil, err
	}
	return s.client.ReopenRequest(ctx, requestID, auth.email, auth.callOpts...)
}

// RequestUploadInput is the BFF input for POST /api/glink/uploads.
type RequestUploadInput struct {
	FileName   string `json:"fileName"`
	FileType   string `json:"fileType"`
	FileSize   int64  `json:"fileSize"`
	EmailProof string `json:"emailProof,omitempty"`
}

// CreateUpload validates MIME type, file size, and rolling 24h per-user quota
// before requesting a signed upload URL from Glink.
func (s *Service) CreateUpload(ctx context.Context, caller *Caller, in RequestUploadInput) (*UploadResponse, error) {
	if err := s.requireEnabled(); err != nil {
		return nil, err
	}
	auth, err := s.resolveReportingAuth(ctx, caller, in.EmailProof, false)
	if err != nil {
		return nil, err
	}

	fileName := strings.TrimSpace(in.FileName)
	if fileName == "" {
		return nil, NewError(http.StatusBadRequest, "FILE_NAME_REQUIRED", "fileName is required")
	}
	fileType := strings.ToLower(strings.TrimSpace(in.FileType))
	maxSize, ok := allowedUploadMaxBytes(fileType)
	if !ok {
		return nil, NewError(http.StatusBadRequest, "INVALID_FILE_TYPE", "Unsupported upload fileType")
	}
	if in.FileSize <= 0 {
		return nil, NewError(http.StatusBadRequest, "INVALID_FILE_SIZE", "fileSize must be positive")
	}
	if in.FileSize > maxSize {
		return nil, NewError(http.StatusRequestEntityTooLarge, "FILE_TOO_LARGE", "File exceeds maximum allowed size for its type")
	}

	ownerID := s.scopedOwnerID(caller.UserID)
	allowed, _, reservationID, err := s.store.ReserveUploadQuota(
		ctx,
		ownerID,
		in.FileSize,
		s.cfg.UploadQuotaBytes,
		s.cfg.UploadQuotaWindow,
		s.now().UTC(),
	)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, NewError(http.StatusTooManyRequests, "UPLOAD_QUOTA_EXCEEDED", formatUploadQuotaExceededMessage(s.cfg.UploadQuotaWindow))
	}

	resp, err := s.client.CreateUpload(ctx, CreateUploadInput{
		Email:    auth.email,
		FileName: fileName,
		FileType: fileType,
		FileSize: in.FileSize,
	}, auth.callOpts...)
	if err != nil {
		s.releaseUploadQuotaBestEffort(ctx, ownerID, reservationID)
		return nil, err
	}
	return resp, nil
}

// VerifyStart starts a 6-digit email OTP verification challenge for the
// authenticated caller's own host email.
func (s *Service) VerifyStart(ctx context.Context, caller *Caller) (*VerifyStartResponse, error) {
	if err := s.requireEnabled(); err != nil {
		return nil, err
	}
	if caller == nil || strings.TrimSpace(caller.UserID) == "" {
		return nil, NewError(http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
	}
	email := normalizeEmail(caller.Email)
	if email == "" {
		return nil, NewError(http.StatusBadRequest, "EMAIL_REQUIRED", "Account does not have an email address")
	}
	return s.client.VerifyStart(ctx, email, "report")
}

// VerifyConfirm confirms a 6-digit email OTP challenge for the caller's own
// host email and persists the encrypted emailProof server-side so subsequent
// requests work seamlessly across page reloads.
func (s *Service) VerifyConfirm(ctx context.Context, caller *Caller, challengeID, code string) (*VerifyConfirmResponse, error) {
	if err := s.requireEnabled(); err != nil {
		return nil, err
	}
	if caller == nil || strings.TrimSpace(caller.UserID) == "" {
		return nil, NewError(http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
	}
	email := normalizeEmail(caller.Email)
	if email == "" {
		return nil, NewError(http.StatusBadRequest, "EMAIL_REQUIRED", "Account does not have an email address")
	}
	if strings.TrimSpace(challengeID) == "" || strings.TrimSpace(code) == "" {
		return nil, NewError(http.StatusBadRequest, "INVALID_VERIFICATION_INPUT", "challengeId and code are required")
	}

	resp, err := s.client.VerifyConfirm(ctx, challengeID, email, code)
	if err != nil {
		return nil, err
	}

	if resp.Verified && strings.TrimSpace(resp.EmailProof) != "" {
		if s.crypto == nil {
			return nil, NewError(http.StatusServiceUnavailable, "ENCRYPTION_UNCONFIGURED", "Glink encryption secret is not configured")
		}
		ownerID := s.scopedOwnerID(caller.UserID)
		enc, err := s.crypto.EncryptEmailProof(ownerID, resp.EmailProof)
		if err != nil {
			return nil, err
		}
		proofEmail := normalizeEmail(resp.Email)
		if proofEmail == "" {
			proofEmail = email
		}
		if err := s.store.UpsertEmailProof(ctx, EmailProofRecord{
			OwnerID:   ownerID,
			Email:     proofEmail,
			ProofEnc:  enc,
			ExpiresAt: resp.ExpiresAt.UTC(),
			UpdatedAt: s.now().UTC(),
		}); err != nil {
			return nil, err
		}
	}

	return resp, nil
}

// UnlinkAccount removes the caller's linked Glink OAuth account.
func (s *Service) UnlinkAccount(ctx context.Context, caller *Caller) error {
	if caller == nil || strings.TrimSpace(caller.UserID) == "" {
		return NewError(http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
	}
	return s.store.DeleteAccountLink(ctx, s.scopedOwnerID(caller.UserID))
}

// CreateClaimHandoff mints a 2-way claim handoff for verified unclaimed requests
// associated with the caller's verified email.
func (s *Service) CreateClaimHandoff(ctx context.Context, caller *Caller) (*ClaimHandoff, error) {
	if err := s.requireEnabled(); err != nil {
		return nil, err
	}
	if caller == nil || strings.TrimSpace(caller.UserID) == "" {
		return nil, NewError(http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
	}

	ownerID := s.scopedOwnerID(caller.UserID)
	// Prefer the caller's host-verified email or verified OTP proof email for
	// claiming guest requests created in this app; fall back to linked Glink email.
	callerEmail := normalizeEmail(caller.Email)
	var (
		email string
		opts  []CallOption
	)
	if caller.EmailVerified && callerEmail != "" {
		email = callerEmail
		if caller.desktopEmailProof != "" {
			opts = append(opts, WithEmailProof(caller.desktopEmailProof))
		}
	} else if s.crypto != nil && callerEmail != "" {
		rec, err := s.store.GetEmailProof(ctx, ownerID)
		if err != nil {
			return nil, err
		}
		if rec != nil && rec.ExpiresAt.After(s.now().UTC()) {
			proofEmail := normalizeEmail(rec.Email)
			if proofEmail == callerEmail {
				if plain, err := s.crypto.DecryptEmailProof(ownerID, rec.ProofEnc); err == nil && strings.TrimSpace(plain) != "" {
					email = proofEmail
					opts = append(opts, WithEmailProof(plain))
				}
			}
		}
	}
	if email == "" {
		link, accessToken, err := s.resolveLinkedAccount(ctx, ownerID)
		if err != nil {
			return nil, err
		}
		if link != nil && accessToken != "" {
			email = normalizeEmail(link.GlinkEmail)
			opts = append(opts, WithBearerToken(accessToken))
		}
	}
	if email == "" {
		return nil, NewError(http.StatusForbidden, "EMAIL_NOT_VERIFIED", "Verified email is required to create a claim handoff")
	}

	return s.client.CreateClaimHandoff(ctx, ClaimHandoffInput{
		Email:          email,
		SourceApp:      s.cfg.SourceApp,
		ExternalUserID: caller.UserID,
	}, opts...)
}

// PreviewClaim previews claimable requests for handoffToken using the caller's
// linked Glink OAuth account.
func (s *Service) PreviewClaim(ctx context.Context, caller *Caller, handoffToken string) (*ClaimPreview, error) {
	if err := s.requireEnabled(); err != nil {
		return nil, err
	}
	if caller == nil || strings.TrimSpace(caller.UserID) == "" {
		return nil, NewError(http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
	}
	if strings.TrimSpace(handoffToken) == "" {
		return nil, NewError(http.StatusBadRequest, "HANDOFF_TOKEN_REQUIRED", "handoffToken is required")
	}
	link, accessToken, err := s.resolveLinkedAccount(ctx, s.scopedOwnerID(caller.UserID))
	if err != nil {
		return nil, err
	}
	if link == nil || accessToken == "" {
		return nil, NewError(http.StatusForbidden, "GLINK_ACCOUNT_NOT_LINKED", "Connect your Glink account before previewing claims")
	}
	return s.client.PreviewClaim(ctx, handoffToken, WithBearerToken(accessToken))
}

// ConfirmClaim atomically claims and/or dismisses selected requests using the
// caller's linked Glink OAuth account.
func (s *Service) ConfirmClaim(ctx context.Context, caller *Caller, in ClaimConfirmInput) (*ClaimConfirmResult, error) {
	if err := s.requireEnabled(); err != nil {
		return nil, err
	}
	if caller == nil || strings.TrimSpace(caller.UserID) == "" {
		return nil, NewError(http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
	}
	if strings.TrimSpace(in.HandoffToken) == "" {
		return nil, NewError(http.StatusBadRequest, "HANDOFF_TOKEN_REQUIRED", "handoffToken is required")
	}
	link, accessToken, err := s.resolveLinkedAccount(ctx, s.scopedOwnerID(caller.UserID))
	if err != nil {
		return nil, err
	}
	if link == nil || accessToken == "" {
		return nil, NewError(http.StatusForbidden, "GLINK_ACCOUNT_NOT_LINKED", "Connect your Glink account before confirming claims")
	}
	return s.client.ConfirmClaim(ctx, in, WithBearerToken(accessToken))
}

// GetEmbedURL builds a themed Glink embed URL, optionally minting a 10-minute
// reporter session token for create-request embeds when caller is verified.
func (s *Service) GetEmbedURL(ctx context.Context, caller *Caller, opts EmbedOptions, mintSession bool) (*EmbedURLResponse, error) {
	if err := s.requireEnabled(); err != nil {
		return nil, err
	}
	if caller == nil || strings.TrimSpace(caller.UserID) == "" {
		return nil, NewError(http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
	}

	var expiresAt *time.Time
	if opts.Kind == EmbedKindCreateRequest && mintSession {
		auth, err := s.resolveReportingAuth(ctx, caller, "", true)
		if err != nil {
			return nil, err
		}
		if auth.emailVerified && auth.email != "" {
			sess, err := s.client.CreateReporterSession(ctx, ReporterSessionInput{
				Email:        auth.email,
				ActivationID: opts.ActivationID,
			}, auth.callOpts...)
			if err != nil {
				return nil, err
			}
			opts.Token = sess.Token
			exp := sess.ExpiresAt.UTC()
			expiresAt = &exp
		}
	}

	embedURL, err := BuildEmbedURL(s.cfg.BaseURL, s.cfg.Username, s.cfg.ProjectSlug, opts)
	if err != nil {
		return nil, NewError(http.StatusBadRequest, "INVALID_EMBED_OPTIONS", err.Error())
	}
	return &EmbedURLResponse{
		URL:       embedURL,
		ExpiresAt: expiresAt,
	}, nil
}

func (s *Service) requireEnabled() error {
	if !s.Enabled() {
		return NewError(http.StatusServiceUnavailable, "GLINK_DISABLED", "Glink integration is not configured")
	}
	return nil
}

func isRequestUnread(lastOwnerActivityAt, readAt *time.Time) bool {
	if lastOwnerActivityAt == nil {
		return false
	}
	if readAt == nil {
		return true
	}
	return lastOwnerActivityAt.After(*readAt)
}

func computeThreadOwnerActivity(thread *Thread) (*time.Time, *string) {
	if thread == nil {
		return nil, nil
	}
	var (
		lastAt   *time.Time
		lastKind string
	)
	for _, c := range thread.Comments {
		if c.Author.Kind != CommentAuthorOwner {
			continue
		}
		t := c.CreatedAt.UTC()
		if lastAt == nil || t.After(*lastAt) || t.Equal(*lastAt) {
			cp := t
			lastAt = &cp
			lastKind = OwnerActivityReply
		}
	}
	for _, ev := range thread.Events {
		if !ev.ByOwner {
			continue
		}
		t := ev.CreatedAt.UTC()
		if lastAt == nil || t.After(*lastAt) {
			cp := t
			lastAt = &cp
			lastKind = OwnerActivityStatusChange
		}
	}
	if lastAt == nil {
		return nil, nil
	}
	k := lastKind
	return lastAt, &k
}

func allowedUploadMaxBytes(mimeType string) (int64, bool) {
	switch mimeType {
	case "image/png", "image/jpeg", "image/gif", "image/webp", "image/avif":
		return maxImageUploadBytes, true
	case "video/mp4", "video/webm", "video/quicktime":
		return maxVideoUploadBytes, true
	default:
		return 0, false
	}
}

func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func normalizeRoutePath(val, fallback string) string {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return fallback
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	if len(trimmed) > 1 {
		trimmed = strings.TrimRight(trimmed, "/")
	}
	return trimmed
}

func joinRoutePath(prefix, suffix string) string {
	base := strings.TrimSuffix(prefix, "/")
	if !strings.HasPrefix(suffix, "/") {
		suffix = "/" + suffix
	}
	return base + suffix
}

func getItemStatesBatched(ctx context.Context, store Store, ownerID, kind string, ids []string) (map[string]ItemState, error) {
	if len(ids) == 0 {
		return map[string]ItemState{}, nil
	}
	result := make(map[string]ItemState, len(ids))
	for batch := range slices.Chunk(ids, maxStoreItemIDs) {
		states, err := store.GetItemStates(ctx, ownerID, kind, batch)
		if err != nil {
			return nil, err
		}
		maps.Copy(result, states)
	}
	return result, nil
}

func (s *Service) reportError(op string, err error) {
	if s != nil && err != nil && s.cfg.OnError != nil {
		s.cfg.OnError(op, err)
	}
}

func (s *Service) retryBestEffortStoreOp(ctx context.Context, op string, fn func(context.Context) error) {
	const maxAttempts = 3
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()

	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := fn(cleanupCtx); err == nil {
			return
		} else {
			lastErr = err
		}
		if attempt+1 < maxAttempts {
			backoff := time.Duration(10*(attempt+1)) * time.Millisecond
			timer := time.NewTimer(backoff)
			select {
			case <-cleanupCtx.Done():
				timer.Stop()
				s.reportError(op, lastErr)
				return
			case <-timer.C:
			}
		}
	}
	s.reportError(op, lastErr)
}

func (s *Service) markRequestReadBestEffort(ctx context.Context, ownerID, requestID string, at time.Time) {
	s.retryBestEffortStoreOp(ctx, "mark_request_read", func(opCtx context.Context) error {
		_, err := s.store.MarkRead(opCtx, ownerID, ItemKindRequest, []string{requestID}, at)
		return err
	})
}

func (s *Service) releaseUploadQuotaBestEffort(ctx context.Context, ownerID string, reservationID int64) {
	s.retryBestEffortStoreOp(ctx, "release_upload_quota", func(opCtx context.Context) error {
		return s.store.ReleaseUploadQuota(opCtx, ownerID, reservationID)
	})
}

func formatUploadQuotaExceededMessage(window time.Duration) string {
	if window == DefaultUploadQuotaWindow {
		return "24-hour upload quota exceeded"
	}
	if window <= 0 {
		return "Upload quota exceeded"
	}
	return fmt.Sprintf("Upload quota exceeded for %s window", window.String())
}
