package glink_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	glink "github.com/kitze/laravel-go-glink"
	laravel "go.laravel.com"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func ptr[T any](v T) *T { return &v }

// mockGlinkServer simulates Glink's /api/external/* endpoints for end-to-end BFF tests.
type mockGlinkServer struct {
	t *testing.T

	mu                 sync.Mutex
	apiKey             string
	categoriesHits     atomic.Int32
	changelogsHits     atomic.Int32
	requestsHits       atomic.Int32
	categories         []glink.Category
	changelogs         []glink.Changelog
	requests           []glink.RequestListItem
	threads            map[string]*glink.Thread
	lastAuthHeader     string
	lastEmailProof     string
	lastCreateReqBody  map[string]any
	refreshCount       int
	expectedPKCEVerif  string
	oauthAccessToken   string
	oauthRefreshToken  string
	rotatedAccessToken string
	rotatedRefreshTok  string
}

func newMockGlinkServer(t *testing.T) (*mockGlinkServer, *httptest.Server) {
	t.Helper()
	now := time.Date(2026, 12, 7, 18, 0, 0, 0, time.UTC)
	m := &mockGlinkServer{
		t:      t,
		apiKey: "glk_test_secret_key",
		categories: []glink.Category{
			{ID: "cat_1", Name: "Bug"},
			{ID: "cat_2", Name: "Feature"},
		},
		changelogs: []glink.Changelog{
			{
				ID:          "chg_1",
				Title:       "v2.4 — Instant Sync",
				Slug:        "v2-4",
				Version:     ptr("2.4.0"),
				PublishedAt: now,
				URL:         "https://glink.so/kitze/artisto/changelog/v2-4",
				Changes:     []glink.ChangelogChange{{ID: "ch_1", Title: "Faster canvas", Tag: "Improvement"}},
				Entries:     []glink.ChangelogEntry{{ID: "ent_1", Emoji: ptr("🚀"), Content: "Markdown body"}},
			},
			{
				ID:          "chg_2",
				Title:       "v2.3 — Dark Mode",
				Slug:        "v2-3",
				Version:     ptr("2.3.0"),
				PublishedAt: now.Add(-24 * time.Hour),
				URL:         "https://glink.so/kitze/artisto/changelog/v2-3",
			},
		},
		threads:            make(map[string]*glink.Thread),
		oauthAccessToken:   "glink_access_v1",
		oauthRefreshToken:  "glink_refresh_v1",
		rotatedAccessToken: "glink_access_v2",
		rotatedRefreshTok:  "glink_refresh_v2",
	}

	srv := httptest.NewServer(http.HandlerFunc(m.serveHTTP))
	t.Cleanup(srv.Close)
	return m, srv
}

func (m *mockGlinkServer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("x-api-key") != m.apiKey {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid api key", "code": "INVALID_API_KEY"})
		return
	}

	m.mu.Lock()
	m.lastAuthHeader = r.Header.Get("Authorization")
	m.lastEmailProof = r.Header.Get("X-Glink-Email-Proof")
	m.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, no-store")

	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/external/categories":
		m.categoriesHits.Add(1)
		m.mu.Lock()
		cats := append([]glink.Category(nil), m.categories...)
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(cats)

	case r.Method == http.MethodGet && r.URL.Path == "/api/external/changelogs":
		m.changelogsHits.Add(1)
		m.mu.Lock()
		ch := append([]glink.Changelog(nil), m.changelogs...)
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(ch)

	case r.Method == http.MethodGet && r.URL.Path == "/api/external/requests":
		m.requestsHits.Add(1)
		m.mu.Lock()
		reqs := append([]glink.RequestListItem(nil), m.requests...)
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(reqs)

	case r.Method == http.MethodPost && r.URL.Path == "/api/external/requests":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		m.mu.Lock()
		m.lastCreateReqBody = body
		now := time.Date(2026, 12, 7, 19, 0, 0, 0, time.UTC)
		created := glink.CreatedRequest{
			ID:          "req_1",
			Title:       body["title"].(string),
			Content:     body["content"].(string),
			CreatedAt:   now,
			UpdatedAt:   now,
			Public:      false,
			ProjectID:   "proj_1",
			StatusLabel: "Open",
		}
		m.requests = append(m.requests, glink.RequestListItem{
			ID:             created.ID,
			Title:          created.Title,
			ContentPreview: created.Content,
			CreatedAt:      now,
			UpdatedAt:      now,
			StatusLabel:    "Open",
		})
		m.threads[created.ID] = &glink.Thread{
			ID:          created.ID,
			Title:       created.Title,
			Content:     created.Content,
			CreatedAt:   now,
			UpdatedAt:   now,
			StatusLabel: "Open",
			Images:      []glink.Attachment{},
			Events:      []glink.RequestEvent{},
			Comments:    []glink.Comment{},
		}
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(created)

	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/external/requests/"):
		id := strings.TrimPrefix(r.URL.Path, "/api/external/requests/")
		m.mu.Lock()
		th, ok := m.threads[id]
		m.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "not found", "code": "NOT_FOUND"})
			return
		}
		_ = json.NewEncoder(w).Encode(th)

	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/comments"):
		var body glink.CreateCommentInput
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(glink.Comment{
			ID:        "cmt_99",
			Text:      body.Text,
			CreatedAt: time.Date(2026, 12, 7, 20, 0, 0, 0, time.UTC),
			Author:    glink.CommentAuthor{Kind: glink.CommentAuthorGuest},
			Images:    []glink.Attachment{},
		})

	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/close"):
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/external/requests/"), "/close")
		_ = json.NewEncoder(w).Encode(glink.CloseReopenResponse{ID: id, Closed: true})

	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/reopen"):
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/external/requests/"), "/reopen")
		_ = json.NewEncoder(w).Encode(glink.CloseReopenResponse{ID: id, Closed: false})

	case r.Method == http.MethodPost && r.URL.Path == "/api/external/uploads":
		_ = json.NewEncoder(w).Encode(glink.UploadResponse{
			ImageID:   "img_1",
			UploadURL: "https://r2.example.com/upload/img_1",
			PublicURL: "https://glink.so/api/images/img_1",
		})

	case r.Method == http.MethodPost && r.URL.Path == "/api/external/reporter-sessions":
		_ = json.NewEncoder(w).Encode(glink.ReporterSessionResponse{
			Token:     "rep_sess_tok_123",
			ExpiresAt: time.Date(2026, 12, 7, 20, 10, 0, 0, time.UTC),
		})

	case r.Method == http.MethodPost && r.URL.Path == "/api/external/verify/start":
		_ = json.NewEncoder(w).Encode(glink.VerifyStartResponse{
			ChallengeID:        "chal_1",
			ExpiresAt:          time.Date(2026, 12, 7, 20, 10, 0, 0, time.UTC),
			ResendAfterSeconds: 60,
		})

	case r.Method == http.MethodPost && r.URL.Path == "/api/external/verify/confirm":
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["code"] != "123456" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid code", "code": "INVALID_CODE"})
			return
		}
		_ = json.NewEncoder(w).Encode(glink.VerifyConfirmResponse{
			Verified:   true,
			Email:      body["email"],
			EmailProof: "hmac_proof_for_" + body["email"],
			ExpiresAt:  time.Date(2026, 12, 8, 20, 0, 0, 0, time.UTC),
		})

	case r.Method == http.MethodPost && r.URL.Path == "/api/external/oauth/token":
		var body glink.OAuthTokenRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		m.mu.Lock()
		defer m.mu.Unlock()
		switch body.GrantType {
		case "authorization_code":
			if body.Code != "valid_auth_code" {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid code", "code": "INVALID_GRANT"})
				return
			}
			m.expectedPKCEVerif = body.CodeVerifier
			_ = json.NewEncoder(w).Encode(glink.OAuthTokenResponse{
				AccessToken:  m.oauthAccessToken,
				RefreshToken: m.oauthRefreshToken,
				ExpiresIn:    3600,
				TokenType:    "Bearer",
				User: glink.GlinkAccountProfile{
					ID:            "glink_u_1",
					Name:          "Kitze",
					Username:      "kitze",
					Email:         "kitze@glink.so",
					EmailVerified: true,
					AvatarURL:     ptr("https://glink.so/avatar.png"),
				},
			})
		case "refresh_token":
			if body.RefreshToken != m.oauthRefreshToken {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid refresh", "code": "INVALID_GRANT"})
				return
			}
			m.refreshCount++
			_ = json.NewEncoder(w).Encode(glink.OAuthTokenResponse{
				AccessToken:  m.rotatedAccessToken,
				RefreshToken: m.rotatedRefreshTok,
				ExpiresIn:    3600,
				TokenType:    "Bearer",
				User: glink.GlinkAccountProfile{
					ID:            "glink_u_1",
					Name:          "Kitze",
					Username:      "kitze",
					Email:         "kitze@glink.so",
					EmailVerified: true,
					AvatarURL:     ptr("https://glink.so/avatar.png"),
				},
			})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}

	case r.Method == http.MethodPost && r.URL.Path == "/api/external/claim-handoff":
		var body glink.ClaimHandoffInput
		_ = json.NewDecoder(r.Body).Decode(&body)
		_ = json.NewEncoder(w).Encode(glink.ClaimHandoff{
			HandoffToken:   "handoff_tok_abc",
			ClaimURL:       "https://glink.so/claim?token=handoff_tok_abc",
			ExpiresAt:      time.Date(2026, 12, 7, 20, 10, 0, 0, time.UTC),
			Email:          body.Email,
			ClaimableCount: 1,
			Requests: []glink.ClaimableRequest{
				{ID: "req_1", Title: "Bug 1", CreatedAt: time.Date(2026, 12, 7, 19, 0, 0, 0, time.UTC), SourceApp: body.SourceApp},
			},
		})

	case r.Method == http.MethodPost && r.URL.Path == "/api/external/claim/preview":
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "bearer required", "code": "UNAUTHORIZED"})
			return
		}
		_ = json.NewEncoder(w).Encode(glink.ClaimPreview{
			Email:       "kitze@glink.so",
			SourceApp:   "artisto",
			ProjectName: "Artisto",
			ExpiresAt:   time.Date(2026, 12, 7, 20, 10, 0, 0, time.UTC),
			Requests: []glink.ClaimableRequest{
				{ID: "req_1", Title: "Bug 1", CreatedAt: time.Date(2026, 12, 7, 19, 0, 0, 0, time.UTC), SourceApp: "artisto"},
			},
		})

	case r.Method == http.MethodPost && r.URL.Path == "/api/external/claim/confirm":
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "bearer required", "code": "UNAUTHORIZED"})
			return
		}
		var body glink.ClaimConfirmInput
		_ = json.NewDecoder(r.Body).Decode(&body)
		_ = json.NewEncoder(w).Encode(glink.ClaimConfirmResult{
			ClaimedCount:   len(body.RequestIDs),
			DismissedCount: len(body.DismissIDs),
			ClaimedIDs:     body.RequestIDs,
			DismissedIDs:   body.DismissIDs,
		})

	default:
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "unknown mock route"})
	}
}

func TestCryptoAndSafeReturnTo(t *testing.T) {
	if _, err := glink.NewCrypto(""); !errors.Is(err, glink.ErrMissingEncryptionSecret) {
		t.Fatalf("expected ErrMissingEncryptionSecret, got %v", err)
	}

	c, err := glink.NewCrypto("super-secret-encryption-key-32-bytes-minimum")
	if err != nil {
		t.Fatalf("NewCrypto: %v", err)
	}

	encTok, err := c.EncryptOAuthToken("access_token_xyz")
	if err != nil {
		t.Fatalf("EncryptOAuthToken: %v", err)
	}
	if strings.Contains(encTok, "access_token_xyz") {
		t.Fatal("ciphertext must not contain plaintext")
	}
	decTok, err := c.DecryptOAuthToken(encTok)
	if err != nil || decTok != "access_token_xyz" {
		t.Fatalf("DecryptOAuthToken = %q, %v", decTok, err)
	}

	// Domain separation: OAuth token ciphertext must fail to decrypt as email proof.
	if _, err := c.DecryptEmailProof(encTok); !errors.Is(err, glink.ErrInvalidCiphertext) {
		t.Fatalf("expected domain-separation failure, got %v", err)
	}

	// Tampering detection.
	tampered := encTok[:len(encTok)-2] + "AA"
	if _, err := c.DecryptOAuthToken(tampered); err == nil {
		t.Fatal("expected tampered ciphertext to fail")
	}

	// PKCE S256 check.
	ver, chal, err := glink.GeneratePKCE()
	if err != nil || len(ver) < 43 || chal != glink.PKCEChallengeS256(ver) {
		t.Fatalf("invalid PKCE pair: ver=%q chal=%q err=%v", ver, chal, err)
	}

	// SafeReturnTo open-redirect checks.
	safeCases := map[string]string{
		"/":                      "/",
		"/settings/glink?tab=1":  "/settings/glink?tab=1",
		"https://evil.com":       "",
		"http://evil.com/path":   "",
		"//evil.com":             "",
		"/\\evil.com":            "",
		"javascript:alert(1)":    "",
		"/ok\r\nSet-Cookie: a=b": "",
		"relative/path":          "",
		"":                       "",
	}
	for input, want := range safeCases {
		if got := glink.SafeReturnTo(input); got != want {
			t.Errorf("SafeReturnTo(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestBuildEmbedURL(t *testing.T) {
	got, err := glink.BuildEmbedURL("https://glink.so", "kitze", "artisto", glink.EmbedOptions{
		Kind:            glink.EmbedKindCreateRequest,
		Theme:           "dark",
		BackgroundColor: "#0b0b0c",
		Token:           "tok_1",
		ActivationID:    "act_2",
	})
	if err != nil {
		t.Fatalf("BuildEmbedURL create-request: %v", err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	if u.Path != "/kitze/artisto/create-request" {
		t.Fatalf("path = %q", u.Path)
	}
	if u.Query().Get("theme") != "dark" || u.Query().Get("backgroundColor") != "#0b0b0c" ||
		u.Query().Get("token") != "tok_1" || u.Query().Get("activationId") != "act_2" {
		t.Fatalf("unexpected query: %s", u.RawQuery)
	}

	widgetURL, err := glink.BuildEmbedURL("", "kitze", "artisto", glink.EmbedOptions{Kind: glink.EmbedKindWidget, Theme: "light"})
	if err != nil || widgetURL != "https://glink.so/kitze/artisto/widget?theme=light" {
		t.Fatalf("widgetURL = %q, err = %v", widgetURL, err)
	}

	chgURL, err := glink.BuildEmbedURL("https://glink.so", "kitze", "artisto", glink.EmbedOptions{
		Kind: glink.EmbedKindChangelogSummary,
		Slug: "v2-4",
	})
	if err != nil || chgURL != "https://glink.so/kitze/artisto/changelog/v2-4/summary" {
		t.Fatalf("chgURL = %q, err = %v", chgURL, err)
	}

	verURL, err := glink.BuildEmbedURL("https://glink.so", "kitze", "artisto", glink.EmbedOptions{
		Kind:    glink.EmbedKindVersionSummary,
		Version: "2.4.0",
	})
	if err != nil || verURL != "https://glink.so/kitze/artisto/changelog/v/2.4.0/summary" {
		t.Fatalf("verURL = %q, err = %v", verURL, err)
	}

	if _, err := glink.BuildEmbedURL("https://glink.so", "kitze", "artisto", glink.EmbedOptions{Kind: glink.EmbedKindVersionSummary}); err == nil {
		t.Fatal("expected error for missing version")
	}
}

func TestClientSWRCachingAndNeverCachesPrivate(t *testing.T) {
	mock, srv := newMockGlinkServer(t)
	now := time.Date(2026, 12, 7, 20, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	client := glink.NewClient(glink.ClientConfig{
		BaseURL:              srv.URL,
		APIKey:               mock.apiKey,
		CacheTTL:             60 * time.Second,
		StaleWhileRevalidate: 5 * time.Minute,
		Now: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		},
	})

	ctx := context.Background()

	// Categories and changelogs are cached.
	if _, err := client.ListCategories(ctx); err != nil {
		t.Fatalf("ListCategories 1: %v", err)
	}
	if _, err := client.ListCategories(ctx); err != nil {
		t.Fatalf("ListCategories 2: %v", err)
	}
	if mock.categoriesHits.Load() != 1 {
		t.Fatalf("expected 1 categories upstream hit, got %d", mock.categoriesHits.Load())
	}

	if _, err := client.ListChangelogs(ctx, 20); err != nil {
		t.Fatalf("ListChangelogs 1: %v", err)
	}
	if _, err := client.ListChangelogs(ctx, 20); err != nil {
		t.Fatalf("ListChangelogs 2: %v", err)
	}
	if mock.changelogsHits.Load() != 1 {
		t.Fatalf("expected 1 changelogs upstream hit, got %d", mock.changelogsHits.Load())
	}

	// Private requests are NEVER cached.
	if _, err := client.ListRequests(ctx, "user@example.com", "all"); err != nil {
		t.Fatalf("ListRequests 1: %v", err)
	}
	if _, err := client.ListRequests(ctx, "user@example.com", "all"); err != nil {
		t.Fatalf("ListRequests 2: %v", err)
	}
	if mock.requestsHits.Load() != 2 {
		t.Fatalf("expected 2 private requests hits (never cached), got %d", mock.requestsHits.Load())
	}

	// InvalidateCache forces immediate refetch.
	client.InvalidateCache()
	if _, err := client.ListCategories(ctx); err != nil {
		t.Fatalf("ListCategories after invalidate: %v", err)
	}
	if mock.categoriesHits.Load() != 2 {
		t.Fatalf("expected 2 categories hits after invalidate, got %d", mock.categoriesHits.Load())
	}

	// Advance past CacheTTL into SWR window -> returns stale immediately and refreshes in background.
	clockMu.Lock()
	now = now.Add(90 * time.Second)
	clockMu.Unlock()
	if _, err := client.ListCategories(ctx); err != nil {
		t.Fatalf("ListCategories SWR: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for mock.categoriesHits.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if mock.categoriesHits.Load() != 3 {
		t.Fatalf("expected async SWR refresh (3 hits), got %d", mock.categoriesHits.Load())
	}
}

func TestGracefulDisabledMode(t *testing.T) {
	svc, err := glink.NewService(glink.Config{
		APIKey: "", // unconfigured
		ResolveIdentity: func(r *http.Request) (*glink.Caller, error) {
			return &glink.Caller{UserID: "usr_1", Email: "u@example.com", EmailVerified: true}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewService disabled: %v", err)
	}
	if svc.Enabled() {
		t.Fatal("expected Enabled() == false")
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/glink/status", nil)
	svc.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status code = %d, body = %s", rec.Code, rec.Body.String())
	}
	var st glink.StatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if st.Enabled || st.CanReport || len(st.Categories) != 0 {
		t.Fatalf("unexpected disabled status: %+v", st)
	}

	// Other endpoints return 503 GLINK_DISABLED.
	rec2 := httptest.NewRecorder()
	svc.Handler().ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/api/glink/changelogs", nil))
	if rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when disabled, got %d", rec2.Code)
	}
}

func TestFullBFFWorkflowsSeenVsReadOAuthClaimQuotaAndOTP(t *testing.T) {
	mock, srv := newMockGlinkServer(t)

	var (
		clockMu sync.Mutex
		now     = time.Date(2026, 12, 7, 19, 30, 0, 0, time.UTC)
	)
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	var currentCaller *glink.Caller
	store := glink.NewMemoryStore()

	svc, err := glink.NewService(glink.Config{
		BaseURL:           srv.URL,
		APIKey:            mock.apiKey,
		ProjectID:         "proj_1",
		Username:          "kitze",
		ProjectSlug:       "artisto",
		SourceApp:         "artisto",
		EncryptionSecret:  "test-secret-for-hkdf-aes256-gcm-key-derivation",
		PublicBaseURL:     "https://artisto.example.com",
		UploadQuotaBytes:  2048, // small quota to test 429
		UploadQuotaWindow: 24 * time.Hour,
		Store:             store,
		Now:               getNow,
		ResolveIdentity: func(r *http.Request) (*glink.Caller, error) {
			return currentCaller, nil
		},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// Mount via Laravel routing.Router + web.Kernel to verify Mount(router, svc) end-to-end!
	rt := routing.New()
	glink.Mount(rt, svc)
	webHandler, err := rt.Handler()
	if err != nil {
		t.Fatalf("rt.Handler: %v", err)
	}
	handler := &web.Kernel{Handler: webHandler}

	doReq := func(method, path string, body any, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		for _, ck := range cookies {
			req.AddCookie(ck)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. Unauthenticated -> 401.
	currentCaller = nil
	if rec := doReq(http.MethodGet, "/api/glink/status", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", rec.Code)
	}

	// 2. Unverified host user -> status enabled, canReport=false, requests rejected 403, then OTP unlocks!
	currentCaller = &glink.Caller{UserID: "usr_unverified", Email: "Unverified@Example.com", EmailVerified: false}
	rec := doReq(http.MethodGet, "/api/glink/status", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status unverified: %d %s", rec.Code, rec.Body.String())
	}
	var st glink.StatusResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if !st.Enabled || st.CanReport || st.EmailVerified || st.UnreadChangelogs != 2 || st.UnseenChangelogs != 2 {
		t.Fatalf("unexpected unverified status: %+v", st)
	}

	// Unverified caller cannot submit or list requests (and spoofed email in body is ignored).
	rec = doReq(http.MethodPost, "/api/glink/requests", map[string]any{
		"title":      "Spoof attempt",
		"content":    "Trying to pass email",
		"guestEmail": "victim@example.com",
		"email":      "victim@example.com",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unverified user submit, got %d %s", rec.Code, rec.Body.String())
	}

	// OTP start + confirm unlocks reporting & persists encrypted proof server-side!
	rec = doReq(http.MethodPost, "/api/glink/verify/start", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("verify/start: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(http.MethodPost, "/api/glink/verify/confirm", map[string]string{
		"challengeId": "chal_1",
		"code":        "123456",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("verify/confirm: %d %s", rec.Code, rec.Body.String())
	}

	// Stored email proof in DB must be encrypted, not plaintext!
	storedProof, err := store.GetEmailProof(context.Background(), "usr_unverified")
	if err != nil || storedProof == nil || strings.Contains(storedProof.ProofEnc, "hmac_proof_for_") {
		t.Fatalf("expected encrypted stored proof, got %+v, err=%v", storedProof, err)
	}

	// Now status shows canReport=true without passing proof from browser!
	rec = doReq(http.MethodGet, "/api/glink/status", nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if !st.CanReport || !st.EmailVerified || st.ReportingEmail != "unverified@example.com" {
		t.Fatalf("expected OTP proof to unlock status, got %+v", st)
	}

	// Submitting a request now works seamlessly and forwards X-Glink-Email-Proof with caller's email!
	rec = doReq(http.MethodPost, "/api/glink/requests", map[string]any{
		"title":      "Canvas bug",
		"content":    "Flickers",
		"guestEmail": "spoofed@evil.com",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create request with OTP proof: %d %s", rec.Code, rec.Body.String())
	}
	mock.mu.Lock()
	if mock.lastEmailProof != "hmac_proof_for_unverified@example.com" {
		t.Fatalf("expected X-Glink-Email-Proof forwarded, got %q", mock.lastEmailProof)
	}
	if mock.lastCreateReqBody["guestEmail"] != "unverified@example.com" {
		t.Fatalf("expected caller email, got %v", mock.lastCreateReqBody["guestEmail"])
	}
	mock.mu.Unlock()

	// 3. Verified host user: test seen vs manual read bell math for changelogs & requests!
	currentCaller = &glink.Caller{UserID: "usr_verified", Email: "kitze@glink.so", EmailVerified: true}

	// Initially: 2 unseen, 2 unread changelogs.
	rec = doReq(http.MethodGet, "/api/glink/changelogs?limit=20", nil)
	var chResp glink.ChangelogsResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &chResp)
	if chResp.UnseenCount != 2 || chResp.UnreadCount != 2 {
		t.Fatalf("initial changelogs counts = %+v", chResp)
	}

	// Opening bell calls POST /changelogs/seen -> unseen drops to 0, unread STAYS 2!
	rec = doReq(http.MethodPost, "/api/glink/changelogs/seen", map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("changelogs/seen: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(http.MethodGet, "/api/glink/changelogs", nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &chResp)
	if chResp.UnseenCount != 0 || chResp.UnreadCount != 2 {
		t.Fatalf("after seen: expected unseen=0, unread=2, got %+v", chResp)
	}

	// Explicit POST /changelogs/read clears red badge for chg_1 only.
	rec = doReq(http.MethodPost, "/api/glink/changelogs/read", map[string]any{"ids": []string{"chg_1"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("changelogs/read: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(http.MethodGet, "/api/glink/changelogs", nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &chResp)
	if chResp.UnreadCount != 1 {
		t.Fatalf("after read chg_1: expected unread=1, got %d", chResp.UnreadCount)
	}

	// DELETE /changelogs/read marks chg_1 unread again (while staying seen!).
	rec = doReq(http.MethodDelete, "/api/glink/changelogs/read", map[string]any{"ids": []string{"chg_1"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE changelogs/read: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(http.MethodGet, "/api/glink/changelogs", nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &chResp)
	if chResp.UnreadCount != 2 || chResp.UnseenCount != 0 {
		t.Fatalf("after mark unread: expected unseen=0 unread=2, got %+v", chResp)
	}

	// Requests unread math: owner reply + status change!
	ownerReplyAt := getNow().Add(5 * time.Minute)
	mock.mu.Lock()
	mock.requests = []glink.RequestListItem{
		{
			ID:                    "req_1",
			Title:                 "Canvas bug",
			CreatedAt:             getNow(),
			UpdatedAt:             ownerReplyAt,
			StatusLabel:           "In Progress",
			LastCommentAt:         &ownerReplyAt,
			LastCommentByOwner:    true,
			LastOwnerActivityAt:   &ownerReplyAt,
			LastOwnerActivityKind: ptr(glink.OwnerActivityReply),
		},
	}
	mock.threads["req_1"] = &glink.Thread{
		ID:          "req_1",
		Title:       "Canvas bug",
		Content:     "Flickers",
		CreatedAt:   getNow(),
		UpdatedAt:   ownerReplyAt,
		StatusLabel: "In Progress",
		Comments: []glink.Comment{
			{ID: "cmt_owner", Text: "Looking into it", CreatedAt: ownerReplyAt, Author: glink.CommentAuthor{Kind: glink.CommentAuthorOwner}},
		},
	}
	mock.mu.Unlock()

	rec = doReq(http.MethodGet, "/api/glink/requests?status=all", nil)
	var reqsResp glink.RequestsResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &reqsResp)
	if reqsResp.UnreadCount != 1 || !reqsResp.Requests[0].Unread || reqsResp.Requests[0].UnreadReason == nil || *reqsResp.Requests[0].UnreadReason != glink.OwnerActivityReply {
		t.Fatalf("expected unread owner_reply, got %+v", reqsResp)
	}

	// Opening thread WITHOUT markRead sets seen=true but leaves unread=true!
	advance(10 * time.Minute)
	rec = doReq(http.MethodGet, "/api/glink/requests/req_1", nil)
	var thResp glink.ThreadWithState
	_ = json.Unmarshal(rec.Body.Bytes(), &thResp)
	if !thResp.Seen || thResp.Read || !thResp.Unread {
		t.Fatalf("opening thread without markRead must stay unread: %+v", thResp)
	}

	// Explicit POST /requests/req_1/read clears unread!
	rec = doReq(http.MethodPost, "/api/glink/requests/req_1/read", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("mark request read: %d", rec.Code)
	}
	rec = doReq(http.MethodGet, "/api/glink/requests", nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &reqsResp)
	if reqsResp.UnreadCount != 0 || reqsResp.Requests[0].Unread {
		t.Fatalf("expected request read to clear unread: %+v", reqsResp)
	}

	// Owner status change AFTER readAt flips request back to unread with reason "status_change"!
	statusChangeAt := getNow().Add(2 * time.Minute)
	mock.mu.Lock()
	mock.requests[0].LastStatusChangeAt = &statusChangeAt
	mock.requests[0].LastOwnerActivityAt = &statusChangeAt
	mock.requests[0].LastOwnerActivityKind = ptr(glink.OwnerActivityStatusChange)
	mock.mu.Unlock()

	rec = doReq(http.MethodGet, "/api/glink/status", nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if st.UnreadRequests != 1 || st.TotalUnread != st.UnreadChangelogs+1 {
		t.Fatalf("expected status_change to re-trigger unreadRequests=1, got %+v", st)
	}

	// Posting a comment marks request read again.
	advance(5 * time.Minute)
	rec = doReq(http.MethodPost, "/api/glink/requests/req_1/comments", map[string]any{"text": "Thanks!"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("post comment: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(http.MethodGet, "/api/glink/requests", nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &reqsResp)
	if reqsResp.UnreadCount != 0 {
		t.Fatalf("expected comment to mark request read, got unread=%d", reqsResp.UnreadCount)
	}

	// Close & reopen.
	if rec := doReq(http.MethodPost, "/api/glink/requests/req_1/close", nil); rec.Code != http.StatusOK {
		t.Fatalf("close: %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/glink/requests/req_1/reopen", nil); rec.Code != http.StatusOK {
		t.Fatalf("reopen: %d", rec.Code)
	}

	// 4. Upload MIME/size validation & rolling 24h quota 429!
	if rec := doReq(http.MethodPost, "/api/glink/uploads", map[string]any{
		"fileName": "bad.pdf", "fileType": "application/pdf", "fileSize": 100,
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid mime, got %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/glink/uploads", map[string]any{
		"fileName": "huge.png", "fileType": "image/png", "fileSize": 20 * 1024 * 1024,
	}); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 file too large, got %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/glink/uploads", map[string]any{
		"fileName": "ok.png", "fileType": "image/png", "fileSize": 1500,
	}); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 first upload, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/api/glink/uploads", map[string]any{
		"fileName": "over.png", "fileType": "image/png", "fileSize": 1000,
	}); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 upload quota exceeded, got %d %s", rec.Code, rec.Body.String())
	}

	// Advance >24h -> rolling quota clears!
	advance(25 * time.Hour)
	if rec := doReq(http.MethodPost, "/api/glink/uploads", map[string]any{
		"fileName": "after-window.png", "fileType": "image/png", "fileSize": 1000,
	}); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 upload after 24h window, got %d %s", rec.Code, rec.Body.String())
	}

	// 5. OAuth 2.0 + PKCE S256 + Login-CSRF protection + popup postMessage + auto token refresh!
	rec = doReq(http.MethodGet, "/api/glink/account/connect?popup=1&returnTo=https://evil.com", nil)
	if rec.Code != http.StatusFound {
		t.Fatalf("account/connect: %d %s", rec.Code, rec.Body.String())
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect: %v", err)
	}
	oauthState := loc.Query().Get("state")
	challenge := loc.Query().Get("code_challenge")
	if oauthState == "" || challenge == "" || loc.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("invalid authorize redirect: %s", loc.String())
	}
	var stateCookie *http.Cookie
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == glink.DefaultOAuthCookieName {
			stateCookie = ck
		}
	}
	if stateCookie == nil || !stateCookie.HttpOnly {
		t.Fatalf("expected HttpOnly oauth state cookie, got %+v", stateCookie)
	}

	// Login-CSRF check: different user tries to finish callback with victim's state cookie!
	currentCaller = &glink.Caller{UserID: "usr_attacker", Email: "attacker@evil.com", EmailVerified: true}
	rec = doReq(http.MethodGet, "/api/glink/account/callback?code=valid_auth_code&state="+url.QueryEscape(oauthState), nil, stateCookie)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 LOGIN_CSRF_MISMATCH, got %d %s", rec.Code, rec.Body.String())
	}

	// Legitimate initiator finishes callback -> popup HTML with exact window.location.origin!
	currentCaller = &glink.Caller{UserID: "usr_verified", Email: "kitze@glink.so", EmailVerified: true}
	rec = doReq(http.MethodGet, "/api/glink/account/callback?code=valid_auth_code&state="+url.QueryEscape(oauthState), nil, stateCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("callback: %d %s", rec.Code, rec.Body.String())
	}
	htmlBody := rec.Body.String()
	if !strings.Contains(htmlBody, "window.opener.postMessage") || !strings.Contains(htmlBody, "window.location.origin") || strings.Contains(htmlBody, `"*"`) || strings.Contains(htmlBody, `'*'`) {
		t.Fatalf("unexpected popup HTML: %s", htmlBody)
	}
	mock.mu.Lock()
	if glink.PKCEChallengeS256(mock.expectedPKCEVerif) != challenge {
		t.Fatalf("PKCE verifier did not match challenge")
	}
	mock.mu.Unlock()

	// Verify tokens are encrypted at rest in store.
	link, err := store.GetAccountLink(context.Background(), "usr_verified")
	if err != nil || link == nil {
		t.Fatalf("expected account link stored, got %+v, err=%v", link, err)
	}
	if strings.Contains(link.AccessTokenEnc, mock.oauthAccessToken) || strings.Contains(link.RefreshTokenEnc, mock.oauthRefreshToken) {
		t.Fatal("OAuth tokens must be encrypted at rest")
	}

	// 6. 2-way claim handoff -> preview -> confirm!
	rec = doReq(http.MethodPost, "/api/glink/account/claim-handoff", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("claim-handoff: %d %s", rec.Code, rec.Body.String())
	}
	var handoff glink.ClaimHandoff
	_ = json.Unmarshal(rec.Body.Bytes(), &handoff)
	if handoff.HandoffToken != "handoff_tok_abc" || handoff.ClaimableCount != 1 {
		t.Fatalf("unexpected handoff: %+v", handoff)
	}

	rec = doReq(http.MethodPost, "/api/glink/account/claim/preview", map[string]string{"handoffToken": handoff.HandoffToken})
	if rec.Code != http.StatusOK {
		t.Fatalf("claim/preview: %d %s", rec.Code, rec.Body.String())
	}

	rec = doReq(http.MethodPost, "/api/glink/account/claim/confirm", glink.ClaimConfirmInput{
		HandoffToken: handoff.HandoffToken,
		RequestIDs:   []string{"req_1"},
		DismissIDs:   []string{},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("claim/confirm: %d %s", rec.Code, rec.Body.String())
	}
	var confirmRes glink.ClaimConfirmResult
	_ = json.Unmarshal(rec.Body.Bytes(), &confirmRes)
	if confirmRes.ClaimedCount != 1 {
		t.Fatalf("unexpected confirmRes: %+v", confirmRes)
	}

	// 7. Automatic OAuth token refresh when within 60s of expiry!
	advance(59*time.Minute + 30*time.Second) // 30s left before 1h expiry
	rec = doReq(http.MethodGet, "/api/glink/requests", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("requests with auto-refresh: %d %s", rec.Code, rec.Body.String())
	}
	mock.mu.Lock()
	if mock.refreshCount != 1 {
		t.Fatalf("expected 1 automatic token refresh, got %d", mock.refreshCount)
	}
	if mock.lastAuthHeader != "Bearer "+mock.rotatedAccessToken {
		t.Fatalf("expected rotated access token in Authorization header, got %q", mock.lastAuthHeader)
	}
	mock.mu.Unlock()

	// 8. Embed URL endpoint (with auto-minted reporter session token for create-request).
	rec = doReq(http.MethodGet, "/api/glink/embed-url?kind=create-request&theme=dark&activationId=act_42", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("embed-url: %d %s", rec.Code, rec.Body.String())
	}
	var embedResp glink.EmbedURLResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &embedResp)
	if !strings.Contains(embedResp.URL, "/kitze/artisto/create-request") || !strings.Contains(embedResp.URL, "token=rep_sess_tok_123") || embedResp.ExpiresAt == nil {
		t.Fatalf("unexpected embedResp: %+v", embedResp)
	}

	// 9. Unlink account -> claim/preview now returns 403 GLINK_ACCOUNT_NOT_LINKED.
	if rec := doReq(http.MethodDelete, "/api/glink/account", nil); rec.Code != http.StatusOK {
		t.Fatalf("DELETE /account: %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/glink/account/claim/preview", map[string]string{"handoffToken": "tok"}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 after unlink, got %d", rec.Code)
	}
}

func TestLaravelPackageRegistration(t *testing.T) {
	pkg := glink.New(func(cfg *glink.Config) {
		cfg.APIKey = ""
		cfg.ResolveIdentity = func(r *http.Request) (*glink.Caller, error) {
			return &glink.Caller{UserID: "usr_1"}, nil
		}
	})
	app, err := laravel.New(laravel.Options{
		Packages: []laravel.Package{pkg},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	if app == nil || pkg.Service() == nil {
		t.Fatal("expected Laravel app and registered glink.Service")
	}
}
