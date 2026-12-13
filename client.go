package glink

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/sync/singleflight"
)

const (
	defaultClientTimeout         = 15 * time.Second
	defaultCacheTTL              = 60 * time.Second
	defaultStaleWhileReval       = 5 * time.Minute
	defaultClientUserAgent       = "laravel-go-glink/0.2"
	maxErrorResponseBodyBytes    = 64 * 1024
	maxUpstreamErrorMessageBytes = 512
	maxResponseBodyBytes         = 16 * 1024 * 1024
	defaultChangelogFetchLimit   = 100
	maxChangelogsCacheEntries    = 256
	maxNewsletterFirstNameRunes  = 120
	maxNewsletterHoneypotRunes   = 200
)

var (
	validRequestIDRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	validScopeTokenRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

func validateRequestID(id string) error {
	if !validRequestIDRe.MatchString(id) {
		return NewError(http.StatusBadRequest, "INVALID_REQUEST_ID", "Invalid request id")
	}
	return nil
}

func validateScopeToken(label, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "." || trimmed == ".." || !validScopeTokenRe.MatchString(trimmed) {
		code := "INVALID_" + strings.ToUpper(strings.ReplaceAll(label, " ", "_"))
		return "", NewError(http.StatusBadRequest, code, fmt.Sprintf("Invalid %s: must match ^[a-zA-Z0-9._-]{1,64}$", label))
	}
	return trimmed, nil
}

func validateVisibilityMode(raw string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	if mode != "cumulative" && mode != "exact" {
		return "", NewError(http.StatusBadRequest, "INVALID_VISIBILITY_MODE", "mode must be cumulative or exact")
	}
	return mode, nil
}

func validateChangelogFilter(in ChangelogFilter) (ChangelogFilter, error) {
	out := ChangelogFilter{
		Limit: clampChangelogLimit(in.Limit),
	}
	if ch := strings.TrimSpace(in.Channel); ch != "" {
		clean, err := validateScopeToken("channel", ch)
		if err != nil {
			return ChangelogFilter{}, err
		}
		out.Channel = clean
	}
	if app := strings.TrimSpace(in.App); app != "" {
		clean, err := validateScopeToken("app", app)
		if err != nil {
			return ChangelogFilter{}, err
		}
		out.App = clean
	}
	if mode := strings.TrimSpace(in.Mode); mode != "" {
		clean, err := validateVisibilityMode(mode)
		if err != nil {
			return ChangelogFilter{}, err
		}
		out.Mode = clean
	}
	return out, nil
}

type changelogsCacheKey struct {
	limit   int
	channel string
	app     string
	mode    string
}

// ClientConfig configures a Glink External API HTTP client.
type ClientConfig struct {
	// BaseURL is the Glink server origin (default: "https://glink.so").
	BaseURL string
	// APIKey is the Glink project API key sent via the x-api-key header.
	APIKey string
	// HTTPClient optionally overrides the underlying *http.Client.
	// Defaults to a client with a 15s timeout.
	HTTPClient *http.Client
	// CacheTTL controls how long public project data (categories, changelogs)
	// stays fresh in memory. Zero defaults to 60s; negative disables caching.
	CacheTTL time.Duration
	// StaleWhileRevalidate controls how long past CacheTTL a stale public cache
	// entry may still be served while refreshing asynchronously in the background.
	// Zero defaults to 5m; negative disables serving stale entries.
	StaleWhileRevalidate time.Duration
	// UserAgent optionally overrides the User-Agent header.
	UserAgent string
	// Now optionally overrides the clock (primarily for tests).
	Now func() time.Time
}

// CallOption configures per-request authentication headers on Client calls.
type CallOption func(*callOptions)

type callOptions struct {
	bearerToken string
	emailProof  string
}

// WithBearerToken attaches Authorization: Bearer <token> to the upstream Glink call.
func WithBearerToken(token string) CallOption {
	return func(o *callOptions) {
		o.bearerToken = strings.TrimSpace(token)
	}
}

// WithEmailProof attaches X-Glink-Email-Proof: <proof> to the upstream Glink call.
func WithEmailProof(proof string) CallOption {
	return func(o *callOptions) {
		o.emailProof = strings.TrimSpace(proof)
	}
}

type cacheEntry[T any] struct {
	value      T
	fetchedAt  time.Time
	refreshing bool
	retryAfter time.Time
}

// Client is a typed HTTP client for Glink's /api/external/* endpoints.
// It optionally caches ONLY project-wide public data (ListCategories and
// ListChangelogs) with thread-safe stale-while-revalidate semantics; per-user
// private data is never cached.
type Client struct {
	baseURL    string
	apiKey     string
	httpClient *http.Client
	cacheTTL   time.Duration
	swrWindow  time.Duration
	userAgent  string
	now        func() time.Time

	sf singleflight.Group

	cacheMu         sync.RWMutex
	cacheGen        uint64
	categoriesCache *cacheEntry[[]Category]
	changelogsCache map[changelogsCacheKey]*cacheEntry[[]Changelog]
}

// NewClient constructs a new Glink External API client.
func NewClient(cfg ClientConfig) *Client {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = DefaultBaseURL
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: defaultClientTimeout,
			// Never follow 3xx redirects automatically so x-api-key and
			// X-Glink-Email-Proof cannot leak to a redirected host.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	ttl := cfg.CacheTTL
	if ttl == 0 {
		ttl = defaultCacheTTL
	}
	swr := cfg.StaleWhileRevalidate
	if swr == 0 {
		swr = defaultStaleWhileReval
	}
	ua := strings.TrimSpace(cfg.UserAgent)
	if ua == "" {
		ua = defaultClientUserAgent
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Client{
		baseURL:         base,
		apiKey:          strings.TrimSpace(cfg.APIKey),
		httpClient:      httpClient,
		cacheTTL:        ttl,
		swrWindow:       swr,
		userAgent:       ua,
		now:             nowFn,
		changelogsCache: make(map[changelogsCacheKey]*cacheEntry[[]Changelog]),
	}
}

// BaseURL returns the configured Glink server origin.
func (c *Client) BaseURL() string {
	return c.baseURL
}

// InvalidateCache clears all cached public project data (categories and changelogs).
func (c *Client) InvalidateCache() {
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	c.cacheGen++
	c.categoriesCache = nil
	c.changelogsCache = make(map[changelogsCacheKey]*cacheEntry[[]Changelog])
}

// ListCategories returns the project's request categories (cached with SWR).
func (c *Client) ListCategories(ctx context.Context) ([]Category, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.cacheTTL > 0 {
		now := c.now()
		// Fast RLock path for fresh hits and in-backoff / in-flight SWR hits.
		c.cacheMu.RLock()
		entry := c.categoriesCache
		if entry != nil {
			age := now.Sub(entry.fetchedAt)
			if age < c.cacheTTL {
				out := slices.Clone(entry.value)
				c.cacheMu.RUnlock()
				return out, nil
			}
			if c.swrWindow > 0 && age < c.cacheTTL+c.swrWindow && (entry.refreshing || now.Before(entry.retryAfter)) {
				out := slices.Clone(entry.value)
				c.cacheMu.RUnlock()
				return out, nil
			}
		}
		c.cacheMu.RUnlock()

		// Upgrade to write lock only if we may need to kick off a background refresh.
		c.cacheMu.Lock()
		entry = c.categoriesCache
		if entry != nil {
			age := now.Sub(entry.fetchedAt)
			if age < c.cacheTTL {
				out := slices.Clone(entry.value)
				c.cacheMu.Unlock()
				return out, nil
			}
			if c.swrWindow > 0 && age < c.cacheTTL+c.swrWindow {
				out := slices.Clone(entry.value)
				if !entry.refreshing && !now.Before(entry.retryAfter) {
					entry.refreshing = true
					gen := c.cacheGen
					go c.refreshCategoriesAsync(gen)
				}
				c.cacheMu.Unlock()
				return out, nil
			}
		}
		c.cacheMu.Unlock()
	}

	gen := c.currentCacheGen()
	sfKey := fmt.Sprintf("categories:%d", gen)
	ch := c.sf.DoChan(sfKey, func() (any, error) {
		return c.fetchAndStoreCategories(gen)
	})

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		cats := res.Val.([]Category)
		return slices.Clone(cats), nil
	}
}

func (c *Client) refreshCategoriesAsync(gen uint64) {
	sfKey := fmt.Sprintf("categories:%d", gen)
	_, _, _ = c.sf.Do(sfKey, func() (any, error) {
		return c.fetchAndStoreCategories(gen)
	})
}

func (c *Client) fetchAndStoreCategories(gen uint64) ([]Category, error) {
	fetchCtx, cancel := context.WithTimeout(context.Background(), defaultClientTimeout)
	defer cancel()
	cats, err := c.fetchCategories(fetchCtx)
	if err != nil {
		c.markCategoriesRefreshFailed(gen)
		return nil, err
	}
	if c.cacheTTL > 0 {
		c.storeCategoriesCache(gen, cats)
	}
	return cats, nil
}

func (c *Client) markCategoriesRefreshFailed(gen uint64) {
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	if c.cacheGen != gen || c.categoriesCache == nil {
		return
	}
	c.categoriesCache.refreshing = false
	c.categoriesCache.retryAfter = c.now().Add(c.cacheTTL)
}

func (c *Client) storeCategoriesCache(gen uint64, cats []Category) {
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	if c.cacheGen != gen {
		return
	}
	c.categoriesCache = &cacheEntry[[]Category]{
		value:     slices.Clone(cats),
		fetchedAt: c.now(),
	}
}

func (c *Client) fetchCategories(ctx context.Context) ([]Category, error) {
	var cats []Category
	if err := c.doJSON(ctx, http.MethodGet, "/api/external/categories", nil, &cats); err != nil {
		return nil, err
	}
	if cats == nil {
		cats = []Category{}
	}
	return cats, nil
}

// ListChangelogs returns published public changelogs (cached with SWR).
// limit is clamped to 1..100 (default 100).
func (c *Client) ListChangelogs(ctx context.Context, limit int) ([]Changelog, error) {
	return c.ListChangelogsWithOptions(ctx, ChangelogFilter{Limit: limit})
}

// ListChangelogsWithOptions returns published public changelogs scoped by
// optional release channel, app slug, visibility mode ("cumulative" | "exact"),
// and limit (cached with SWR per normalized filter).
func (c *Client) ListChangelogsWithOptions(ctx context.Context, opts ChangelogFilter) ([]Changelog, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	filter, err := validateChangelogFilter(opts)
	if err != nil {
		return nil, err
	}
	cacheKey := changelogsCacheKey{
		limit:   filter.Limit,
		channel: filter.Channel,
		app:     filter.App,
		mode:    filter.Mode,
	}

	if c.cacheTTL > 0 {
		now := c.now()
		// Fast RLock path for fresh hits and in-backoff / in-flight SWR hits.
		c.cacheMu.RLock()
		entry := c.changelogsCache[cacheKey]
		if entry != nil {
			age := now.Sub(entry.fetchedAt)
			if age < c.cacheTTL {
				out := cloneChangelogs(entry.value)
				c.cacheMu.RUnlock()
				return out, nil
			}
			if c.swrWindow > 0 && age < c.cacheTTL+c.swrWindow && (entry.refreshing || now.Before(entry.retryAfter)) {
				out := cloneChangelogs(entry.value)
				c.cacheMu.RUnlock()
				return out, nil
			}
		}
		c.cacheMu.RUnlock()

		// Upgrade to write lock only if we may need to kick off a background refresh.
		c.cacheMu.Lock()
		entry = c.changelogsCache[cacheKey]
		if entry != nil {
			age := now.Sub(entry.fetchedAt)
			if age < c.cacheTTL {
				out := cloneChangelogs(entry.value)
				c.cacheMu.Unlock()
				return out, nil
			}
			if c.swrWindow > 0 && age < c.cacheTTL+c.swrWindow {
				out := cloneChangelogs(entry.value)
				if !entry.refreshing && !now.Before(entry.retryAfter) {
					entry.refreshing = true
					gen := c.cacheGen
					go c.refreshChangelogsAsync(gen, filter, cacheKey)
				}
				c.cacheMu.Unlock()
				return out, nil
			}
		}
		c.cacheMu.Unlock()
	}

	gen := c.currentCacheGen()
	sfKey := fmt.Sprintf("changelogs:%d:%d:%s:%s:%s", gen, filter.Limit, filter.Channel, filter.App, filter.Mode)
	ch := c.sf.DoChan(sfKey, func() (any, error) {
		return c.fetchAndStoreChangelogs(gen, filter, cacheKey)
	})

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		items := res.Val.([]Changelog)
		return cloneChangelogs(items), nil
	}
}

func (c *Client) refreshChangelogsAsync(gen uint64, filter ChangelogFilter, cacheKey changelogsCacheKey) {
	sfKey := fmt.Sprintf("changelogs:%d:%d:%s:%s:%s", gen, filter.Limit, filter.Channel, filter.App, filter.Mode)
	_, _, _ = c.sf.Do(sfKey, func() (any, error) {
		return c.fetchAndStoreChangelogs(gen, filter, cacheKey)
	})
}

func (c *Client) fetchAndStoreChangelogs(gen uint64, filter ChangelogFilter, cacheKey changelogsCacheKey) ([]Changelog, error) {
	fetchCtx, cancel := context.WithTimeout(context.Background(), defaultClientTimeout)
	defer cancel()
	items, err := c.fetchChangelogs(fetchCtx, filter)
	if err != nil {
		c.markChangelogsRefreshFailed(gen, cacheKey)
		return nil, err
	}
	if c.cacheTTL > 0 {
		c.storeChangelogsCache(gen, cacheKey, items)
	}
	return items, nil
}

func (c *Client) markChangelogsRefreshFailed(gen uint64, cacheKey changelogsCacheKey) {
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	if c.cacheGen != gen {
		return
	}
	if entry := c.changelogsCache[cacheKey]; entry != nil {
		entry.refreshing = false
		entry.retryAfter = c.now().Add(c.cacheTTL)
	}
}

func (c *Client) storeChangelogsCache(gen uint64, cacheKey changelogsCacheKey, items []Changelog) {
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	if c.cacheGen != gen {
		return
	}
	c.setChangelogsCacheLocked(cacheKey, items)
}

func (c *Client) setChangelogsCacheLocked(cacheKey changelogsCacheKey, items []Changelog) {
	now := c.now()
	if _, exists := c.changelogsCache[cacheKey]; !exists && len(c.changelogsCache) >= maxChangelogsCacheEntries {
		// Evict expired entries first; if still at capacity, reset map to bound memory.
		maxAge := c.cacheTTL + c.swrWindow
		if maxAge < c.cacheTTL {
			maxAge = c.cacheTTL
		}
		for k, v := range c.changelogsCache {
			if now.Sub(v.fetchedAt) >= maxAge {
				delete(c.changelogsCache, k)
			}
		}
		if len(c.changelogsCache) >= maxChangelogsCacheEntries {
			c.changelogsCache = make(map[changelogsCacheKey]*cacheEntry[[]Changelog])
		}
	}
	c.changelogsCache[cacheKey] = &cacheEntry[[]Changelog]{
		value:     cloneChangelogs(items),
		fetchedAt: now,
	}
}

func (c *Client) fetchChangelogs(ctx context.Context, filter ChangelogFilter) ([]Changelog, error) {
	var items []Changelog
	q := url.Values{}
	q.Set("limit", strconv.Itoa(filter.Limit))
	if filter.Channel != "" {
		q.Set("channel", filter.Channel)
	}
	if filter.App != "" {
		q.Set("app", filter.App)
	}
	if filter.Mode != "" {
		q.Set("mode", filter.Mode)
	}
	path := "/api/external/changelogs?" + q.Encode()
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &items); err != nil {
		return nil, err
	}
	if items == nil {
		items = []Changelog{}
	}
	for i := range items {
		normalizeChangelog(&items[i])
	}
	return items, nil
}

func (c *Client) currentCacheGen() uint64 {
	c.cacheMu.RLock()
	defer c.cacheMu.RUnlock()
	return c.cacheGen
}

// CreateUpload requests a signed upload URL for a bug report attachment.
func (c *Client) CreateUpload(ctx context.Context, req CreateUploadInput, opts ...CallOption) (*UploadResponse, error) {
	var out UploadResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/external/uploads", req, &out, opts...); err != nil {
		return nil, err
	}
	if strings.TrimSpace(out.ImageID) == "" || strings.TrimSpace(out.UploadURL) == "" {
		return nil, NewError(http.StatusBadGateway, "GLINK_INVALID_RESPONSE", "Missing upload metadata in Glink response")
	}
	return &out, nil
}

// CreateRequest submits a new private request to Glink.
func (c *Client) CreateRequest(ctx context.Context, req CreateRequestInput, opts ...CallOption) (*CreatedRequest, error) {
	var out CreatedRequest
	if err := c.doJSON(ctx, http.MethodPost, "/api/external/requests", req, &out, opts...); err != nil {
		return nil, err
	}
	if strings.TrimSpace(out.ID) == "" {
		return nil, NewError(http.StatusBadGateway, "GLINK_INVALID_RESPONSE", "Missing request id in Glink response")
	}
	return &out, nil
}

// ListRequests fetches the caller's private requests. Never cached.
func (c *Client) ListRequests(ctx context.Context, email, status string, opts ...CallOption) ([]RequestListItem, error) {
	q := url.Values{}
	if e := strings.TrimSpace(email); e != "" {
		q.Set("email", e)
	}
	if st := strings.TrimSpace(status); st != "" {
		q.Set("status", st)
	}
	path := "/api/external/requests"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}

	var out []RequestListItem
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out, opts...); err != nil {
		return nil, err
	}
	if out == nil {
		out = []RequestListItem{}
	}
	return out, nil
}

// GetThread fetches a full request thread by ID. Never cached.
func (c *Client) GetThread(ctx context.Context, id, email string, opts ...CallOption) (*Thread, error) {
	if err := validateRequestID(id); err != nil {
		return nil, err
	}
	path := "/api/external/requests/" + url.PathEscape(id)
	if e := strings.TrimSpace(email); e != "" {
		path += "?email=" + url.QueryEscape(e)
	}
	var out Thread
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out, opts...); err != nil {
		return nil, err
	}
	if strings.TrimSpace(out.ID) == "" {
		return nil, NewError(http.StatusBadGateway, "GLINK_INVALID_RESPONSE", "Missing thread id in Glink response")
	}
	normalizeThread(&out)
	return &out, nil
}

// CreateComment posts a reply comment on an existing request thread.
func (c *Client) CreateComment(ctx context.Context, requestID string, req CreateCommentInput, opts ...CallOption) (*Comment, error) {
	if err := validateRequestID(requestID); err != nil {
		return nil, err
	}
	path := "/api/external/requests/" + url.PathEscape(requestID) + "/comments"
	var out Comment
	if err := c.doJSON(ctx, http.MethodPost, path, req, &out, opts...); err != nil {
		return nil, err
	}
	if strings.TrimSpace(out.ID) == "" {
		return nil, NewError(http.StatusBadGateway, "GLINK_INVALID_RESPONSE", "Missing comment id in Glink response")
	}
	normalizeComment(&out)
	return &out, nil
}

// CloseRequest closes a request thread (idempotent).
func (c *Client) CloseRequest(ctx context.Context, requestID, email string, opts ...CallOption) (*CloseReopenResponse, error) {
	return c.toggleRequestClosed(ctx, requestID, email, "close", opts...)
}

// ReopenRequest reopens a closed request thread (idempotent).
func (c *Client) ReopenRequest(ctx context.Context, requestID, email string, opts ...CallOption) (*CloseReopenResponse, error) {
	return c.toggleRequestClosed(ctx, requestID, email, "reopen", opts...)
}

func (c *Client) toggleRequestClosed(ctx context.Context, requestID, email, action string, opts ...CallOption) (*CloseReopenResponse, error) {
	if err := validateRequestID(requestID); err != nil {
		return nil, err
	}
	body := map[string]string{}
	if e := strings.TrimSpace(email); e != "" {
		body["email"] = e
	}
	path := "/api/external/requests/" + url.PathEscape(requestID) + "/" + action
	var out CloseReopenResponse
	if err := c.doJSON(ctx, http.MethodPost, path, body, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// CreateReporterSession mints a short-lived signed iframe reporter session token.
func (c *Client) CreateReporterSession(ctx context.Context, req ReporterSessionInput, opts ...CallOption) (*ReporterSessionResponse, error) {
	var out ReporterSessionResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/external/reporter-sessions", req, &out, opts...); err != nil {
		return nil, err
	}
	if strings.TrimSpace(out.Token) == "" {
		return nil, NewError(http.StatusBadGateway, "GLINK_INVALID_RESPONSE", "Missing token in Glink reporter session response")
	}
	return &out, nil
}

// VerifyStart initiates a 6-digit email OTP verification challenge for an
// unverified reporter email.
func (c *Client) VerifyStart(ctx context.Context, email, purpose string) (*VerifyStartResponse, error) {
	if strings.TrimSpace(purpose) == "" {
		purpose = "report"
	}
	body := map[string]string{
		"email":   strings.TrimSpace(email),
		"purpose": purpose,
	}
	var out VerifyStartResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/external/verify/start", body, &out); err != nil {
		return nil, err
	}
	if strings.TrimSpace(out.ChallengeID) == "" {
		return nil, NewError(http.StatusBadGateway, "GLINK_INVALID_RESPONSE", "Missing challengeId in Glink verification response")
	}
	return &out, nil
}

// VerifyConfirm verifies a 6-digit email OTP challenge and returns a signed
// 24-hour email proof token.
func (c *Client) VerifyConfirm(ctx context.Context, challengeID, email, code string) (*VerifyConfirmResponse, error) {
	body := map[string]string{
		"challengeId": strings.TrimSpace(challengeID),
		"email":       strings.TrimSpace(email),
		"code":        strings.TrimSpace(code),
	}
	var out VerifyConfirmResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/external/verify/confirm", body, &out); err != nil {
		return nil, err
	}
	if out.Verified && strings.TrimSpace(out.EmailProof) == "" {
		return nil, NewError(http.StatusBadGateway, "GLINK_INVALID_RESPONSE", "Missing emailProof in Glink verification response")
	}
	return &out, nil
}

// CreateClaimHandoff creates a single-use 2-way claim handoff for verified
// unclaimed requests matching req.Email.
func (c *Client) CreateClaimHandoff(ctx context.Context, req ClaimHandoffInput, opts ...CallOption) (*ClaimHandoff, error) {
	var out ClaimHandoff
	if err := c.doJSON(ctx, http.MethodPost, "/api/external/claim-handoff", req, &out, opts...); err != nil {
		return nil, err
	}
	normalizeClaimHandoff(&out)
	return &out, nil
}

// PreviewClaim previews claimable requests for a handoff token as the
// authenticated Glink user (requires WithBearerToken).
func (c *Client) PreviewClaim(ctx context.Context, handoffToken string, opts ...CallOption) (*ClaimPreview, error) {
	body := map[string]string{"handoffToken": strings.TrimSpace(handoffToken)}
	var out ClaimPreview
	if err := c.doJSON(ctx, http.MethodPost, "/api/external/claim/preview", body, &out, opts...); err != nil {
		return nil, err
	}
	normalizeClaimPreview(&out)
	return &out, nil
}

// ConfirmClaim atomically claims and/or dismisses selected requests for a
// handoff token as the authenticated Glink user (requires WithBearerToken).
func (c *Client) ConfirmClaim(ctx context.Context, req ClaimConfirmInput, opts ...CallOption) (*ClaimConfirmResult, error) {
	if req.RequestIDs == nil {
		req.RequestIDs = []string{}
	}
	if req.DismissIDs == nil {
		req.DismissIDs = []string{}
	}
	var out ClaimConfirmResult
	if err := c.doJSON(ctx, http.MethodPost, "/api/external/claim/confirm", req, &out, opts...); err != nil {
		return nil, err
	}
	normalizeClaimConfirmResult(&out)
	return &out, nil
}

// ExchangeOAuthToken exchanges an authorization code + PKCE verifier or a
// refresh token for Glink OAuth access/refresh tokens.
func (c *Client) ExchangeOAuthToken(ctx context.Context, req OAuthTokenRequest) (*OAuthTokenResponse, error) {
	var out OAuthTokenResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/external/oauth/token", req, &out); err != nil {
		return nil, err
	}
	if strings.TrimSpace(out.AccessToken) == "" {
		return nil, NewError(http.StatusBadGateway, "GLINK_INVALID_RESPONSE", "Missing accessToken in Glink OAuth response")
	}
	return &out, nil
}

// GetMe returns the authenticated Glink user profile for bearerToken.
func (c *Client) GetMe(ctx context.Context, bearerToken string) (*GlinkAccountProfile, error) {
	tok := strings.TrimSpace(bearerToken)
	if tok == "" {
		return nil, NewError(http.StatusUnauthorized, "MISSING_BEARER_TOKEN", "Bearer token is required")
	}
	var out GlinkAccountProfile
	if err := c.doJSON(ctx, http.MethodGet, "/api/external/me", nil, &out, WithBearerToken(tok)); err != nil {
		return nil, err
	}
	if strings.TrimSpace(out.ID) == "" {
		return nil, NewError(http.StatusBadGateway, "GLINK_INVALID_RESPONSE", "Missing user id in Glink profile response")
	}
	return &out, nil
}

// SubscribeNewsletter subscribes a contact to a public Glink project newsletter
// via POST /api/public/newsletter/subscribe without leaking x-api-key.
func (c *Client) SubscribeNewsletter(ctx context.Context, req NewsletterSubscribeInput) (*NewsletterSubscribeResponse, error) {
	username, err := validateScopeToken("username", req.Username)
	if err != nil {
		return nil, err
	}
	projectSlug, err := validateScopeToken("projectSlug", req.ProjectSlug)
	if err != nil {
		return nil, err
	}
	email := normalizeEmail(req.Email)
	if !isValidEmail(email) {
		return nil, NewError(http.StatusBadRequest, "INVALID_EMAIL", "A valid email address is required")
	}

	firstName := sanitizeControlChars(req.FirstName)
	if utf8.RuneCountInString(firstName) > maxNewsletterFirstNameRunes {
		return nil, NewError(http.StatusBadRequest, "INVALID_FIRST_NAME", "firstName must be 120 characters or fewer")
	}
	honeypot := strings.TrimSpace(req.Honeypot)
	if utf8.RuneCountInString(honeypot) > maxNewsletterHoneypotRunes {
		honeypot = truncateRunes(honeypot, maxNewsletterHoneypotRunes)
	}

	payload := NewsletterSubscribeInput{
		Username:    username,
		ProjectSlug: projectSlug,
		Email:       email,
		FirstName:   firstName,
		Honeypot:    honeypot,
	}

	var out NewsletterSubscribeResponse
	if err := c.doPublicJSON(ctx, http.MethodPost, "/api/public/newsletter/subscribe", payload, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) doPublicJSON(ctx context.Context, method, path string, reqBody any, respBody any) error {
	if c == nil {
		return NewError(http.StatusServiceUnavailable, "GLINK_UNAVAILABLE", "Glink client is not initialized")
	}
	return c.executeJSON(ctx, method, path, reqBody, respBody, false)
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody any, respBody any, opts ...CallOption) error {
	if c == nil || c.apiKey == "" {
		return NewError(http.StatusServiceUnavailable, "GLINK_DISABLED", "Glink API key is not configured")
	}
	return c.executeJSON(ctx, method, path, reqBody, respBody, true, opts...)
}

func (c *Client) executeJSON(ctx context.Context, method, path string, reqBody any, respBody any, includeAPIKey bool, opts ...CallOption) error {
	var co callOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&co)
		}
	}

	var bodyReader io.Reader
	if reqBody != nil {
		encoded, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("glink: marshal request %s %s: %w", method, path, err)
		}
		bodyReader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return fmt.Errorf("glink: build request %s %s: %w", method, path, err)
	}
	if includeAPIKey {
		req.Header.Set("x-api-key", c.apiKey)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if co.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+co.bearerToken)
	}
	if co.emailProof != "" {
		req.Header.Set("X-Glink-Email-Proof", co.emailProof)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return translateTransportError(ctx, method, path, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorResponseBodyBytes))
		return parseGlinkError(resp.StatusCode, raw)
	}

	if respBody == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil
	}
	if resp.StatusCode == http.StatusNoContent {
		return NewError(http.StatusBadGateway, "GLINK_EMPTY_RESPONSE", "Empty response from Glink")
	}

	raw, exceeded, err := readBoundedBytes(resp.Body, maxResponseBodyBytes)
	if err != nil {
		return translateTransportError(ctx, method, path, err)
	}
	if exceeded {
		return NewError(http.StatusBadGateway, "GLINK_RESPONSE_TOO_LARGE", "Upstream Glink response exceeds maximum allowed size")
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return NewError(http.StatusBadGateway, "GLINK_EMPTY_RESPONSE", "Empty response from Glink")
	}
	if bytes.Equal(trimmed, []byte("null")) && !isSlicePointer(respBody) {
		return NewError(http.StatusBadGateway, "GLINK_INVALID_RESPONSE", "Unexpected null response from Glink")
	}
	if err := json.Unmarshal(trimmed, respBody); err != nil {
		return wrapError(http.StatusBadGateway, "GLINK_INVALID_RESPONSE", "Invalid JSON response from Glink", err)
	}
	return nil
}

func readBoundedBytes(r io.Reader, limit int64) ([]byte, bool, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > limit {
		return nil, true, nil
	}
	return data, false, nil
}

func isSlicePointer(v any) bool {
	if v == nil {
		return false
	}
	rv := reflect.ValueOf(v)
	return rv.Kind() == reflect.Pointer && rv.Elem().Kind() == reflect.Slice
}

func translateTransportError(ctx context.Context, method, path string, err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
		return fmt.Errorf("glink: %s %s: %w", method, path, err)
	}
	if isTimeoutError(err) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return wrapError(http.StatusGatewayTimeout, "GLINK_UPSTREAM_TIMEOUT", "Upstream Glink request timed out", err)
	}
	return wrapError(http.StatusBadGateway, "GLINK_UPSTREAM_UNAVAILABLE", "Upstream Glink request failed", err)
}

func isTimeoutError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func parseGlinkError(status int, raw []byte) *GlinkError {
	fallback := http.StatusText(status)
	if fallback == "" {
		fallback = "Upstream error"
	}

	var parsed struct {
		Error   string `json:"error"`
		Message string `json:"message"`
		Code    string `json:"code"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return &GlinkError{
			Status:  status,
			Message: fallback,
		}
	}

	msg := strings.TrimSpace(parsed.Error)
	if msg == "" {
		msg = strings.TrimSpace(parsed.Message)
	}
	if msg == "" {
		msg = fallback
	}
	msg = truncateUTF8Bytes(msg, maxUpstreamErrorMessageBytes)
	code := truncateUTF8Bytes(strings.TrimSpace(parsed.Code), 128)
	return &GlinkError{
		Status:  status,
		Code:    code,
		Message: msg,
	}
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func clampChangelogLimit(limit int) int {
	if limit <= 0 {
		return defaultChangelogFetchLimit
	}
	if limit > 100 {
		return 100
	}
	return limit
}

func cloneChangelogs(in []Changelog) []Changelog {
	if in == nil {
		return []Changelog{}
	}
	out := make([]Changelog, len(in))
	for i, ch := range in {
		ch.Changes = slices.Clone(ch.Changes)
		if ch.Changes == nil {
			ch.Changes = []ChangelogChange{}
		}
		if ch.Entries != nil {
			entries := make([]ChangelogEntry, len(ch.Entries))
			for j, ent := range ch.Entries {
				ent.Media = slices.Clone(ent.Media)
				if ent.Media == nil {
					ent.Media = []ChangelogMedia{}
				}
				entries[j] = ent
			}
			ch.Entries = entries
		} else {
			ch.Entries = []ChangelogEntry{}
		}
		out[i] = ch
	}
	return out
}
