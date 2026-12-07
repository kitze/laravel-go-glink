package glink

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultClientTimeout       = 15 * time.Second
	defaultCacheTTL            = 60 * time.Second
	defaultStaleWhileReval     = 5 * time.Minute
	defaultClientUserAgent     = "laravel-go-glink/0.1"
	maxErrorResponseBodyBytes  = 64 * 1024
	maxResponseBodyBytes       = 16 * 1024 * 1024
	defaultChangelogFetchLimit = 20
)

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

	cacheMu         sync.RWMutex
	cacheGen        uint64
	categoriesCache *cacheEntry[[]Category]
	changelogsCache map[int]*cacheEntry[[]Changelog]
}

// NewClient constructs a new Glink External API client.
func NewClient(cfg ClientConfig) *Client {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = DefaultBaseURL
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultClientTimeout}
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
		changelogsCache: make(map[int]*cacheEntry[[]Changelog]),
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
	c.changelogsCache = make(map[int]*cacheEntry[[]Changelog])
}

// ListCategories returns the project's request categories (cached with SWR).
func (c *Client) ListCategories(ctx context.Context) ([]Category, error) {
	if c.cacheTTL > 0 {
		now := c.now()
		c.cacheMu.Lock()
		entry := c.categoriesCache
		if entry != nil {
			age := now.Sub(entry.fetchedAt)
			if age < c.cacheTTL {
				out := slices.Clone(entry.value)
				c.cacheMu.Unlock()
				return out, nil
			}
			if c.swrWindow > 0 && age < c.cacheTTL+c.swrWindow {
				out := slices.Clone(entry.value)
				if !entry.refreshing {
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
	cats, err := c.fetchCategories(ctx)
	if err != nil {
		return nil, err
	}
	if c.cacheTTL > 0 {
		c.storeCategoriesCache(gen, cats)
	}
	return slices.Clone(cats), nil
}

func (c *Client) refreshCategoriesAsync(gen uint64) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultClientTimeout)
	defer cancel()

	cats, err := c.fetchCategories(ctx)
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	if c.cacheGen != gen {
		return
	}
	if err != nil {
		if c.categoriesCache != nil {
			c.categoriesCache.refreshing = false
		}
		return
	}
	c.categoriesCache = &cacheEntry[[]Category]{
		value:     slices.Clone(cats),
		fetchedAt: c.now(),
	}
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
// limit is clamped to 1..100 (default 20).
func (c *Client) ListChangelogs(ctx context.Context, limit int) ([]Changelog, error) {
	limit = clampChangelogLimit(limit)

	if c.cacheTTL > 0 {
		now := c.now()
		c.cacheMu.Lock()
		entry := c.changelogsCache[limit]
		if entry != nil {
			age := now.Sub(entry.fetchedAt)
			if age < c.cacheTTL {
				out := cloneChangelogs(entry.value)
				c.cacheMu.Unlock()
				return out, nil
			}
			if c.swrWindow > 0 && age < c.cacheTTL+c.swrWindow {
				out := cloneChangelogs(entry.value)
				if !entry.refreshing {
					entry.refreshing = true
					gen := c.cacheGen
					go c.refreshChangelogsAsync(gen, limit)
				}
				c.cacheMu.Unlock()
				return out, nil
			}
		}
		c.cacheMu.Unlock()
	}

	gen := c.currentCacheGen()
	items, err := c.fetchChangelogs(ctx, limit)
	if err != nil {
		return nil, err
	}
	if c.cacheTTL > 0 {
		c.storeChangelogsCache(gen, limit, items)
	}
	return cloneChangelogs(items), nil
}

func (c *Client) refreshChangelogsAsync(gen uint64, limit int) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultClientTimeout)
	defer cancel()

	items, err := c.fetchChangelogs(ctx, limit)
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	if c.cacheGen != gen {
		return
	}
	if err != nil {
		if entry := c.changelogsCache[limit]; entry != nil {
			entry.refreshing = false
		}
		return
	}
	c.changelogsCache[limit] = &cacheEntry[[]Changelog]{
		value:     cloneChangelogs(items),
		fetchedAt: c.now(),
	}
}

func (c *Client) storeChangelogsCache(gen uint64, limit int, items []Changelog) {
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	if c.cacheGen != gen {
		return
	}
	c.changelogsCache[limit] = &cacheEntry[[]Changelog]{
		value:     cloneChangelogs(items),
		fetchedAt: c.now(),
	}
}

func (c *Client) fetchChangelogs(ctx context.Context, limit int) ([]Changelog, error) {
	var items []Changelog
	path := "/api/external/changelogs?limit=" + strconv.Itoa(limit)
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
	return &out, nil
}

// CreateRequest submits a new private request to Glink.
func (c *Client) CreateRequest(ctx context.Context, req CreateRequestInput, opts ...CallOption) (*CreatedRequest, error) {
	var out CreatedRequest
	if err := c.doJSON(ctx, http.MethodPost, "/api/external/requests", req, &out, opts...); err != nil {
		return nil, err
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
	if strings.TrimSpace(id) == "" {
		return nil, NewError(http.StatusBadRequest, "INVALID_REQUEST_ID", "request id is required")
	}
	path := "/api/external/requests/" + url.PathEscape(id)
	if e := strings.TrimSpace(email); e != "" {
		path += "?email=" + url.QueryEscape(e)
	}
	var out Thread
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out, opts...); err != nil {
		return nil, err
	}
	normalizeThread(&out)
	return &out, nil
}

// CreateComment posts a reply comment on an existing request thread.
func (c *Client) CreateComment(ctx context.Context, requestID string, req CreateCommentInput, opts ...CallOption) (*Comment, error) {
	if strings.TrimSpace(requestID) == "" {
		return nil, NewError(http.StatusBadRequest, "INVALID_REQUEST_ID", "request id is required")
	}
	path := "/api/external/requests/" + url.PathEscape(requestID) + "/comments"
	var out Comment
	if err := c.doJSON(ctx, http.MethodPost, path, req, &out, opts...); err != nil {
		return nil, err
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
	if strings.TrimSpace(requestID) == "" {
		return nil, NewError(http.StatusBadRequest, "INVALID_REQUEST_ID", "request id is required")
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
	return &out, nil
}

// GetMe returns the authenticated Glink user profile for bearerToken.
func (c *Client) GetMe(ctx context.Context, bearerToken string) (*GlinkAccountProfile, error) {
	var out GlinkAccountProfile
	if err := c.doJSON(ctx, http.MethodGet, "/api/external/me", nil, &out, WithBearerToken(bearerToken)); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody any, respBody any, opts ...CallOption) error {
	if c == nil || c.apiKey == "" {
		return NewError(http.StatusServiceUnavailable, "GLINK_DISABLED", "Glink API key is not configured")
	}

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
	req.Header.Set("x-api-key", c.apiKey)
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
		return fmt.Errorf("glink: %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorResponseBodyBytes))
		return parseGlinkError(resp.StatusCode, raw)
	}

	if respBody == nil || resp.StatusCode == http.StatusNoContent {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil
	}

	dec := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if err := dec.Decode(respBody); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return fmt.Errorf("glink: decode response %s %s: %w", method, path, err)
	}
	return nil
}

func parseGlinkError(status int, raw []byte) *GlinkError {
	var parsed struct {
		Error   string `json:"error"`
		Message string `json:"message"`
		Code    string `json:"code"`
	}
	_ = json.Unmarshal(raw, &parsed)

	msg := strings.TrimSpace(parsed.Error)
	if msg == "" {
		msg = strings.TrimSpace(parsed.Message)
	}
	if msg == "" {
		msg = strings.TrimSpace(string(raw))
	}
	if msg == "" {
		msg = http.StatusText(status)
	}
	return &GlinkError{
		Status:  status,
		Code:    strings.TrimSpace(parsed.Code),
		Message: msg,
	}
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
