package glink_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	lastOAuthRedirect  string
	lastChangelogsLim  string
	refreshCount       int
	failUploads        bool
	failRefresh        bool
	failCategories     bool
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
		fail := m.failCategories
		cats := append([]glink.Category(nil), m.categories...)
		m.mu.Unlock()
		if fail {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("<html><body>502 Bad Gateway WAF</body></html>"))
			return
		}
		_ = json.NewEncoder(w).Encode(cats)

	case r.Method == http.MethodGet && r.URL.Path == "/api/external/changelogs":
		m.changelogsHits.Add(1)
		m.mu.Lock()
		m.lastChangelogsLim = r.URL.Query().Get("limit")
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
		m.mu.Lock()
		fail := m.failUploads
		m.mu.Unlock()
		if fail {
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "r2 unavailable", "code": "UPLOAD_FAILED"})
			return
		}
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
			ExpiresAt:  time.Now().UTC().Add(24 * time.Hour),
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
			m.lastOAuthRedirect = body.RedirectURI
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
			if m.failRefresh || body.RefreshToken != m.oauthRefreshToken {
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
	if _, err := glink.NewCrypto("too-short-secret"); !errors.Is(err, glink.ErrWeakEncryptionSecret) {
		t.Fatalf("expected ErrWeakEncryptionSecret for <32 bytes, got %v", err)
	}

	c, err := glink.NewCrypto("super-secret-encryption-key-32-bytes-minimum")
	if err != nil {
		t.Fatalf("NewCrypto: %v", err)
	}
	// Secret trimming normalization: surrounding whitespace must derive the same key.
	cTrimmed, err := glink.NewCrypto("  super-secret-encryption-key-32-bytes-minimum\n")
	if err != nil {
		t.Fatalf("NewCrypto trimmed: %v", err)
	}

	// Empty ownerID rejected.
	if _, err := c.EncryptOAuthToken("", "tok"); !errors.Is(err, glink.ErrInvalidOwnerID) {
		t.Fatalf("expected ErrInvalidOwnerID on EncryptOAuthToken, got %v", err)
	}
	if _, err := c.EncryptEmailProof("  ", "prf"); !errors.Is(err, glink.ErrInvalidOwnerID) {
		t.Fatalf("expected ErrInvalidOwnerID on EncryptEmailProof, got %v", err)
	}

	encTok, err := c.EncryptOAuthToken("user_a", "access_token_xyz")
	if err != nil {
		t.Fatalf("EncryptOAuthToken: %v", err)
	}
	if !strings.HasPrefix(encTok, "v2:") {
		t.Fatalf("expected v2: ciphertext prefix, got %q", encTok)
	}
	if strings.Contains(encTok, "access_token_xyz") {
		t.Fatal("ciphertext must not contain plaintext")
	}
	decTok, err := cTrimmed.DecryptOAuthToken("user_a", encTok)
	if err != nil || decTok != "access_token_xyz" {
		t.Fatalf("DecryptOAuthToken = %q, %v", decTok, err)
	}

	// H2: Owner-bound AAD rejects cross-owner ciphertext swap!
	if _, err := c.DecryptOAuthToken("user_b", encTok); !errors.Is(err, glink.ErrInvalidCiphertext) {
		t.Fatalf("expected cross-owner OAuth decrypt to fail, got %v", err)
	}

	encProof, err := c.EncryptEmailProof("user_a", "proof_abc")
	if err != nil {
		t.Fatalf("EncryptEmailProof: %v", err)
	}
	if _, err := c.DecryptEmailProof("user_b", encProof); !errors.Is(err, glink.ErrInvalidCiphertext) {
		t.Fatalf("expected cross-owner email proof decrypt to fail, got %v", err)
	}

	// Domain separation: OAuth token ciphertext must fail to decrypt as email proof.
	if _, err := c.DecryptEmailProof("user_a", encTok); !errors.Is(err, glink.ErrInvalidCiphertext) {
		t.Fatalf("expected domain-separation failure, got %v", err)
	}

	// Tampering detection.
	tampered := encTok[:len(encTok)-2] + "AA"
	if _, err := c.DecryptOAuthToken("user_a", tampered); err == nil {
		t.Fatal("expected tampered ciphertext to fail")
	}

	// M5: OpenOAuthState enforces Exp inside Crypto and preserves RedirectURI.
	expiredState, err := c.SealOAuthState(glink.OAuthStatePayload{
		State:        "st_1",
		CodeVerifier: "ver_1",
		OwnerID:      "user_a",
		RedirectURI:  "https://app.example.com/api/glink/account/callback",
		Exp:          time.Now().UTC().Add(-time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("SealOAuthState expired: %v", err)
	}
	if _, err := c.OpenOAuthState(expiredState); !errors.Is(err, glink.ErrInvalidCiphertext) {
		t.Fatalf("expected ErrInvalidCiphertext for expired OAuth state, got %v", err)
	}

	validState, err := c.SealOAuthState(glink.OAuthStatePayload{
		State:        "st_2",
		CodeVerifier: "ver_2",
		OwnerID:      "user_a",
		RedirectURI:  "https://app.example.com/api/glink/account/callback",
		Exp:          time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("SealOAuthState valid: %v", err)
	}
	opened, err := c.OpenOAuthState(validState)
	if err != nil || opened.RedirectURI != "https://app.example.com/api/glink/account/callback" {
		t.Fatalf("OpenOAuthState valid = %+v, err=%v", opened, err)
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

	// M9: No double path-encoding (spaces encoded once as %20, never %2520).
	spacedURL, err := glink.BuildEmbedURL("https://glink.so", "a b", "my slug", glink.EmbedOptions{Kind: glink.EmbedKindWidget})
	if err != nil {
		t.Fatalf("BuildEmbedURL spaced: %v", err)
	}
	if spacedURL != "https://glink.so/a%20b/my%20slug/widget" || strings.Contains(spacedURL, "%2520") {
		t.Fatalf("expected single-encoded path, got %q", spacedURL)
	}

	// M9: Reject non-localhost http:// baseURL, allow localhost/127.0.0.1/[::1].
	if _, err := glink.BuildEmbedURL("http://glink.so", "kitze", "artisto", glink.EmbedOptions{}); err == nil {
		t.Fatal("expected error for non-localhost http baseURL")
	}
	for _, localBase := range []string{"http://localhost:3000", "http://127.0.0.1:8080", "http://[::1]:8080"} {
		if _, err := glink.BuildEmbedURL(localBase, "kitze", "artisto", glink.EmbedOptions{}); err != nil {
			t.Fatalf("expected localhost baseURL %q to succeed, got %v", localBase, err)
		}
	}

	// Reject path traversal segments and invalid CSS BackgroundColor.
	if _, err := glink.BuildEmbedURL("https://glink.so", "..", "artisto", glink.EmbedOptions{}); err == nil {
		t.Fatal("expected error for '..' username segment")
	}
	if _, err := glink.BuildEmbedURL("https://glink.so", "kitze", "artisto", glink.EmbedOptions{BackgroundColor: "red; background:url(javascript:alert(1))"}); err == nil {
		t.Fatal("expected error for invalid CSS backgroundColor")
	}
	if _, err := glink.BuildEmbedURL("https://glink.so", "kitze", "artisto", glink.EmbedOptions{BackgroundColor: "transparent"}); err != nil {
		t.Fatalf("expected named color 'transparent' to succeed, got %v", err)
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
		} else if method != http.MethodGet && method != http.MethodHead {
			req.Header.Set("X-Requested-With", "fetch")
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

	// Legitimate initiator finishes callback -> popup HTML with BOTH BroadcastChannel and exact window.location.origin!
	currentCaller = &glink.Caller{UserID: "usr_verified", Email: "kitze@glink.so", EmailVerified: true}
	rec = doReq(http.MethodGet, "/api/glink/account/callback?code=valid_auth_code&state="+url.QueryEscape(oauthState), nil, stateCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("callback: %d %s", rec.Code, rec.Body.String())
	}
	htmlBody := rec.Body.String()
	if !strings.Contains(htmlBody, "BroadcastChannel") || !strings.Contains(htmlBody, `"glink:oauth"`) ||
		!strings.Contains(htmlBody, "window.opener.postMessage") || !strings.Contains(htmlBody, "window.location.origin") ||
		strings.Contains(htmlBody, `"*"`) || strings.Contains(htmlBody, `'*'`) {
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

func TestClientSecurityHardening(t *testing.T) {
	// H1: Default http.Client refuses 3xx redirects so x-api-key and X-Glink-Email-Proof never leak!
	var redirectTargetHit atomic.Bool
	var leakedAPIKey, leakedProof string
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHit.Store(true)
		leakedAPIKey = r.Header.Get("x-api-key")
		leakedProof = r.Header.Get("X-Glink-Email-Proof")
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/stolen", http.StatusFound)
	}))
	defer redirectSrv.Close()

	client := glink.NewClient(glink.ClientConfig{
		BaseURL: redirectSrv.URL,
		APIKey:  "glk_super_secret",
	})
	_, err := client.ListRequests(context.Background(), "u@example.com", "all", glink.WithEmailProof("proof_secret"))
	if err == nil {
		t.Fatal("expected 302 redirect to fail as non-2xx error")
	}
	if redirectTargetHit.Load() || leakedAPIKey != "" || leakedProof != "" {
		t.Fatalf("redirect target must NEVER be followed or receive credentials (hit=%v key=%q proof=%q)", redirectTargetHit.Load(), leakedAPIKey, leakedProof)
	}

	// H4 + M8: Empty 200 body -> 502 GLINK_EMPTY_RESPONSE; missing required fields -> 502; HTML WAF error -> StatusText; JSON error capped at 512B.
	edgeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/external/categories":
			w.WriteHeader(http.StatusOK) // empty body!
		case "/api/external/oauth/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"accessToken":"","refreshToken":"r"}`))
		case "/api/external/requests":
			if r.Method == http.MethodPost {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"id":"","title":"x"}`))
				return
			}
			// Non-JSON HTML WAF error page
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("<html><body><h1>Cloudflare WAF Blocked</h1>" + strings.Repeat("A", 4096) + "</body></html>"))
		case "/api/external/verify/confirm":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"verified":true,"email":"a@b.com","emailProof":""}`))
		case "/api/external/changelogs":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error": strings.Repeat("E", 2000),
				"code":  "BIG_ERR",
			})
		}
	}))
	defer edgeSrv.Close()

	edgeClient := glink.NewClient(glink.ClientConfig{
		BaseURL:  edgeSrv.URL,
		APIKey:   "glk_secret",
		CacheTTL: -1,
	})
	ctx := context.Background()

	var ge *glink.GlinkError
	if _, err := edgeClient.ListCategories(ctx); !errors.As(err, &ge) || ge.Status != http.StatusBadGateway || ge.Code != "GLINK_EMPTY_RESPONSE" {
		t.Fatalf("expected 502 GLINK_EMPTY_RESPONSE on empty body, got %v", err)
	}
	if _, err := edgeClient.ExchangeOAuthToken(ctx, glink.OAuthTokenRequest{GrantType: "authorization_code"}); !errors.As(err, &ge) || ge.Code != "GLINK_INVALID_RESPONSE" {
		t.Fatalf("expected GLINK_INVALID_RESPONSE for empty accessToken, got %v", err)
	}
	if _, err := edgeClient.CreateRequest(ctx, glink.CreateRequestInput{Title: "t", Content: "c"}); !errors.As(err, &ge) || ge.Code != "GLINK_INVALID_RESPONSE" {
		t.Fatalf("expected GLINK_INVALID_RESPONSE for empty request ID, got %v", err)
	}
	if _, err := edgeClient.VerifyConfirm(ctx, "c1", "a@b.com", "123456"); !errors.As(err, &ge) || ge.Code != "GLINK_INVALID_RESPONSE" {
		t.Fatalf("expected GLINK_INVALID_RESPONSE for empty emailProof, got %v", err)
	}
	if _, err := edgeClient.ListRequests(ctx, "a@b.com", "all"); !errors.As(err, &ge) || ge.Status != http.StatusForbidden || ge.Message != "Forbidden" || strings.Contains(ge.Message, "<html>") {
		t.Fatalf("expected StatusText 'Forbidden' for non-JSON HTML error, got %+v", ge)
	}
	if _, err := edgeClient.ListChangelogs(ctx, 10); !errors.As(err, &ge) || len(ge.Message) != 512 {
		t.Fatalf("expected JSON error message capped at 512 bytes, got len=%d err=%v", len(ge.Message), err)
	}

	// M1: Request ID path traversal rejected before any HTTP call.
	for _, badID := range []string{"", "..", "../claim/confirm", "..%2Fclaim%2Fconfirm", "req/1", "a b", strings.Repeat("x", 129)} {
		if _, err := edgeClient.GetThread(ctx, badID, ""); !errors.As(err, &ge) || ge.Code != "INVALID_REQUEST_ID" {
			t.Fatalf("GetThread(%q) expected INVALID_REQUEST_ID, got %v", badID, err)
		}
		if _, err := edgeClient.CreateComment(ctx, badID, glink.CreateCommentInput{Text: "hi"}); !errors.As(err, &ge) || ge.Code != "INVALID_REQUEST_ID" {
			t.Fatalf("CreateComment(%q) expected INVALID_REQUEST_ID, got %v", badID, err)
		}
		if _, err := edgeClient.CloseRequest(ctx, badID, ""); !errors.As(err, &ge) || ge.Code != "INVALID_REQUEST_ID" {
			t.Fatalf("CloseRequest(%q) expected INVALID_REQUEST_ID, got %v", badID, err)
		}
	}

	// Low: GetMe("") rejected locally without calling upstream.
	if _, err := edgeClient.GetMe(ctx, "   "); !errors.As(err, &ge) || ge.Code != "MISSING_BEARER_TOKEN" {
		t.Fatalf("expected MISSING_BEARER_TOKEN for empty GetMe token, got %v", err)
	}
}

func TestClientSWRBackoffAndSingleflight(t *testing.T) {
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
	// Prime cache.
	if _, err := client.ListCategories(ctx); err != nil {
		t.Fatalf("prime categories: %v", err)
	}
	if mock.categoriesHits.Load() != 1 {
		t.Fatalf("expected 1 hit, got %d", mock.categoriesHits.Load())
	}

	// Simulate outage during SWR window -> background refresh fails once, then backs off for CacheTTL!
	mock.mu.Lock()
	mock.failCategories = true
	mock.mu.Unlock()

	clockMu.Lock()
	now = now.Add(90 * time.Second)
	clockMu.Unlock()

	if _, err := client.ListCategories(ctx); err != nil {
		t.Fatalf("SWR stale hit should still succeed: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for mock.categoriesHits.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	// Give refresh goroutine a moment to record backoff.
	time.Sleep(30 * time.Millisecond)

	// Calling 10 more times at the same timestamp must NOT hammer upstream!
	for range 10 {
		if _, err := client.ListCategories(ctx); err != nil {
			t.Fatalf("backoff SWR hit: %v", err)
		}
	}
	time.Sleep(30 * time.Millisecond)
	if hits := mock.categoriesHits.Load(); hits != 2 {
		t.Fatalf("expected backoff to prevent hammering upstream (2 hits), got %d", hits)
	}
}

func TestMemoryStoreHardening(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 7, 20, 0, 0, 0, time.UTC)
	store := glink.NewMemoryStore()
	store.Now = func() time.Time { return now }

	// H3: Empty ownerID rejected everywhere.
	if _, err := store.GetItemStates(ctx, "", glink.ItemKindChangelog, []string{"a"}); !errors.Is(err, glink.ErrInvalidOwnerID) {
		t.Fatalf("expected ErrInvalidOwnerID, got %v", err)
	}
	if _, err := store.MarkSeen(ctx, " ", glink.ItemKindChangelog, []string{"a"}, now); !errors.Is(err, glink.ErrInvalidOwnerID) {
		t.Fatalf("expected ErrInvalidOwnerID, got %v", err)
	}
	if _, err := store.MarkRead(ctx, "", glink.ItemKindChangelog, []string{"a"}, now); !errors.Is(err, glink.ErrInvalidOwnerID) {
		t.Fatalf("expected ErrInvalidOwnerID, got %v", err)
	}
	if _, err := store.MarkUnread(ctx, "", glink.ItemKindChangelog, []string{"a"}, now); !errors.Is(err, glink.ErrInvalidOwnerID) {
		t.Fatalf("expected ErrInvalidOwnerID, got %v", err)
	}
	if _, err := store.GetAccountLink(ctx, ""); !errors.Is(err, glink.ErrInvalidOwnerID) {
		t.Fatalf("expected ErrInvalidOwnerID, got %v", err)
	}
	if err := store.UpsertAccountLink(ctx, glink.AccountLink{OwnerID: ""}); !errors.Is(err, glink.ErrInvalidOwnerID) {
		t.Fatalf("expected ErrInvalidOwnerID, got %v", err)
	}
	if err := store.DeleteAccountLink(ctx, ""); !errors.Is(err, glink.ErrInvalidOwnerID) {
		t.Fatalf("expected ErrInvalidOwnerID, got %v", err)
	}
	if _, err := store.GetEmailProof(ctx, ""); !errors.Is(err, glink.ErrInvalidOwnerID) {
		t.Fatalf("expected ErrInvalidOwnerID, got %v", err)
	}
	if err := store.UpsertEmailProof(ctx, glink.EmailProofRecord{OwnerID: ""}); !errors.Is(err, glink.ErrInvalidOwnerID) {
		t.Fatalf("expected ErrInvalidOwnerID, got %v", err)
	}
	if err := store.DeleteEmailProof(ctx, ""); !errors.Is(err, glink.ErrInvalidOwnerID) {
		t.Fatalf("expected ErrInvalidOwnerID, got %v", err)
	}
	if _, _, _, err := store.ReserveUploadQuota(ctx, "", 10, 100, time.Hour, now); !errors.Is(err, glink.ErrInvalidOwnerID) {
		t.Fatalf("expected ErrInvalidOwnerID, got %v", err)
	}
	if err := store.ReleaseUploadQuota(ctx, "", 1); !errors.Is(err, glink.ErrInvalidOwnerID) {
		t.Fatalf("expected ErrInvalidOwnerID, got %v", err)
	}

	// M2: Cap itemIDs at 500.
	over := make([]string, 501)
	for i := range over {
		over[i] = fmt.Sprintf("id_%d", i)
	}
	if _, err := store.GetItemStates(ctx, "u1", glink.ItemKindChangelog, over); !errors.Is(err, glink.ErrTooManyItems) {
		t.Fatalf("expected ErrTooManyItems, got %v", err)
	}

	// M3: Preserve original first-seen timestamp across MarkRead and repeated MarkSeen.
	t0 := now
	t1 := t0.Add(time.Minute)
	t2 := t1.Add(time.Minute)
	_, _ = store.MarkSeen(ctx, "u1", glink.ItemKindChangelog, []string{"c1"}, t0)
	_, _ = store.MarkRead(ctx, "u1", glink.ItemKindChangelog, []string{"c1"}, t1)
	_, _ = store.MarkSeen(ctx, "u1", glink.ItemKindChangelog, []string{"c1"}, t2)
	states, err := store.GetItemStates(ctx, "u1", glink.ItemKindChangelog, []string{"c1"})
	if err != nil || !states["c1"].SeenAt.Equal(t0) || !states["c1"].ReadAt.Equal(t1) {
		t.Fatalf("expected first seen_at=t0 and read_at=t1, got %+v err=%v", states["c1"], err)
	}

	// M10: Expired email proof filtered out.
	_ = store.UpsertEmailProof(ctx, glink.EmailProofRecord{
		OwnerID:   "u1",
		Email:     "u@example.com",
		ProofEnc:  "enc",
		ExpiresAt: now.Add(-time.Second),
	})
	if rec, err := store.GetEmailProof(ctx, "u1"); err != nil || rec != nil {
		t.Fatalf("expected nil for expired proof, got %+v err=%v", rec, err)
	}
}

func TestBFFSecurityFixesAndWireSync(t *testing.T) {
	mock, srv := newMockGlinkServer(t)
	now := time.Now().UTC().Truncate(time.Second)
	var clockMu sync.Mutex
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

	store := glink.NewMemoryStore()
	store.Now = getNow
	caller := &glink.Caller{UserID: "usr_1", Email: "u@example.com", EmailVerified: true}

	svc, err := glink.NewService(glink.Config{
		BaseURL:           srv.URL,
		APIKey:            mock.apiKey,
		ProjectID:         "proj_1",
		Username:          "kitze",
		ProjectSlug:       "artisto",
		SourceApp:         "artisto",
		EncryptionSecret:  "bff-security-test-secret-at-least-32-bytes!",
		PublicBaseURL:     "https://app.example.com",
		UploadQuotaBytes:  1000,
		UploadQuotaWindow: 24 * time.Hour,
		Store:             store,
		Now:               getNow,
		ResolveIdentity: func(r *http.Request) (*glink.Caller, error) {
			return caller, nil
		},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	rt := routing.New()
	glink.Mount(rt, svc)
	webHandler, err := rt.Handler()
	if err != nil {
		t.Fatalf("rt.Handler: %v", err)
	}
	mounted := &web.Kernel{Handler: webHandler}

	// 1. CSRF enforcement (C2 H1):
	// (a) Missing X-Requested-With and non-JSON Content-Type -> 403 CSRF_REJECTED.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/glink/changelogs/read", strings.NewReader(`{"ids":["chg_1"]}`))
	req.Header.Set("Content-Type", "text/plain")
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "CSRF_REJECTED") {
		t.Fatalf("expected 403 CSRF_REJECTED for text/plain form POST, got %d %s", rec.Code, rec.Body.String())
	}

	// (b) Sec-Fetch-Site: cross-site -> 403 CSRF_REJECTED even with JSON header!
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/glink/changelogs/read", strings.NewReader(`{"ids":["chg_1"]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "CSRF_REJECTED") {
		t.Fatalf("expected 403 CSRF_REJECTED for Sec-Fetch-Site: cross-site, got %d %s", rec.Code, rec.Body.String())
	}

	// (c) Mismatched Origin vs PublicBaseURL -> 403 CSRF_REJECTED.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/glink/changelogs/read", strings.NewReader(`{"ids":["chg_1"]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://evil.example.com")
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "CSRF_REJECTED") {
		t.Fatalf("expected 403 CSRF_REJECTED for Origin mismatch, got %d %s", rec.Code, rec.Body.String())
	}

	// (d) Valid same-origin JSON request succeeds!
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/glink/changelogs/read", strings.NewReader(`{"ids":["chg_1"]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Origin", "https://app.example.com")
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid same-origin POST, got %d %s", rec.Code, rec.Body.String())
	}

	// 2. Wire sync: POST /changelogs/unread & POST /requests/{id}/unread!
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/glink/changelogs/unread", strings.NewReader(`{"ids":["chg_1"]}`))
	req.Header.Set("Content-Type", "application/json")
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /changelogs/unread: %d %s", rec.Code, rec.Body.String())
	}
	states, _ := store.GetItemStates(context.Background(), "usr_1", glink.ItemKindChangelog, []string{"chg_1"})
	if states["chg_1"].ReadAt != nil {
		t.Fatalf("expected POST /changelogs/unread to clear read_at, got %+v", states["chg_1"])
	}

	// Setup a request thread with owner reply to test GET ?markRead=1 removal & POST /requests/{id}/unread.
	ownerReplyAt := getNow().Add(time.Minute)
	mock.mu.Lock()
	mock.threads["req_1"] = &glink.Thread{
		ID:          "req_1",
		Title:       "Bug",
		Content:     "Details",
		CreatedAt:   getNow(),
		UpdatedAt:   ownerReplyAt,
		StatusLabel: "Open",
		Comments: []glink.Comment{
			{ID: "c1", Text: "Reply", CreatedAt: ownerReplyAt, Author: glink.CommentAuthor{Kind: glink.CommentAuthorOwner}},
		},
	}
	mock.mu.Unlock()

	// GET /requests/req_1?markRead=1 must NOT mark read (only seen)!
	advance(2 * time.Minute)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/glink/requests/req_1?markRead=1", nil)
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /requests/req_1?markRead=1: %d %s", rec.Code, rec.Body.String())
	}
	var th glink.ThreadWithState
	_ = json.Unmarshal(rec.Body.Bytes(), &th)
	if !th.Seen || th.Read || !th.Unread {
		t.Fatalf("GET ?markRead=1 must NOT mark request read, got %+v", th)
	}

	// POST /requests/req_1/read then POST /requests/req_1/unread.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/glink/requests/req_1/read", nil)
	req.Header.Set("X-Requested-With", "fetch")
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /requests/req_1/read: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/glink/requests/req_1/unread", nil)
	req.Header.Set("X-Requested-With", "fetch")
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /requests/req_1/unread: %d %s", rec.Code, rec.Body.String())
	}
	reqStates, _ := store.GetItemStates(context.Background(), "usr_1", glink.ItemKindRequest, []string{"req_1"})
	if reqStates["req_1"].ReadAt != nil {
		t.Fatalf("expected POST /requests/req_1/unread to clear read_at, got %+v", reqStates["req_1"])
	}

	// 3. Wire sync: GET /embed-url?kind=create-request&authenticated=0 does NOT mint session token!
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/glink/embed-url?kind=create-request&authenticated=0", nil)
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("embed-url authenticated=0: %d %s", rec.Code, rec.Body.String())
	}
	var embedResp glink.EmbedURLResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &embedResp)
	if strings.Contains(embedResp.URL, "token=") || embedResp.ExpiresAt != nil {
		t.Fatalf("expected no minted token with authenticated=0, got %+v", embedResp)
	}

	// 4. M4/M8: Clamp ?limit=-5 and ?limit=9999 to 1..100, and cap mark-seen ids at 100.
	rec = httptest.NewRecorder()
	mounted.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/glink/changelogs?limit=-5", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("changelogs limit=-5: %d", rec.Code)
	}
	mock.mu.Lock()
	if mock.lastChangelogsLim != "1" {
		t.Fatalf("expected limit=-5 clamped to 1, got %q", mock.lastChangelogsLim)
	}
	mock.mu.Unlock()

	rec = httptest.NewRecorder()
	mounted.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/glink/changelogs?limit=9999", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("changelogs limit=9999: %d", rec.Code)
	}
	mock.mu.Lock()
	if mock.lastChangelogsLim != "100" {
		t.Fatalf("expected limit=9999 clamped to 100, got %q", mock.lastChangelogsLim)
	}
	mock.mu.Unlock()

	manyIDs := make([]string, 101)
	for i := range manyIDs {
		manyIDs[i] = fmt.Sprintf("chg_%d", i)
	}
	bodyBytes, _ := json.Marshal(map[string]any{"ids": manyIDs})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/glink/changelogs/read", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "TOO_MANY_IDS") {
		t.Fatalf("expected 400 TOO_MANY_IDS for 101 ids, got %d %s", rec.Code, rec.Body.String())
	}

	// 5. H4: Upload quota refund when upstream CreateUpload fails!
	mock.mu.Lock()
	mock.failUploads = true
	mock.mu.Unlock()
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/glink/uploads", strings.NewReader(`{"fileName":"a.png","fileType":"image/png","fileSize":900}`))
	req.Header.Set("Content-Type", "application/json")
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected upstream 500 failure, got %d", rec.Code)
	}
	// Restore upstream -> retry with 900 bytes MUST succeed (quota was refunded, not permanently debited)!
	mock.mu.Lock()
	mock.failUploads = false
	mock.mu.Unlock()
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/glink/uploads", strings.NewReader(`{"fileName":"a.png","fileType":"image/png","fileSize":900}`))
	req.Header.Set("Content-Type", "application/json")
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 after quota refund on upstream failure, got %d %s", rec.Code, rec.Body.String())
	}

	// 6. H2: Dead OAuth refresh link cleanup on upstream 401 INVALID_GRANT!
	cryptoHelper, _ := glink.NewCrypto("bff-security-test-secret-at-least-32-bytes!")
	accEnc, _ := cryptoHelper.EncryptOAuthToken("usr_1", "old_acc")
	refEnc, _ := cryptoHelper.EncryptOAuthToken("usr_1", "dead_refresh")
	_ = store.UpsertAccountLink(context.Background(), glink.AccountLink{
		OwnerID:         "usr_1",
		GlinkUserID:     "gu_dead",
		GlinkEmail:      "dead@glink.so",
		AccessTokenEnc:  accEnc,
		RefreshTokenEnc: refEnc,
		TokenExpiresAt:  getNow().Add(-time.Minute), // expired -> triggers refresh
		LinkedAt:        getNow().Add(-time.Hour),
		UpdatedAt:       getNow().Add(-time.Hour),
	})
	mock.mu.Lock()
	mock.failRefresh = true
	mock.mu.Unlock()

	// GET /status degrades cleanly AND deletes the dead account link!
	rec = httptest.NewRecorder()
	mounted.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/glink/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status with dead refresh token: %d %s", rec.Code, rec.Body.String())
	}
	if link, err := store.GetAccountLink(context.Background(), "usr_1"); err != nil || link != nil {
		t.Fatalf("expected dead account link to be deleted after 401 refresh failure, got %+v err=%v", link, err)
	}

	// 7. M5/M6: Popup HTML on MISSING_OAUTH_STATE / INVALID_OAUTH_STATE when ?popup=1 + error message cap & escaping!
	rec = httptest.NewRecorder()
	mounted.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/glink/account/callback?popup=1", nil))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Header().Get("Content-Type"), "text/html") || !strings.Contains(rec.Body.String(), "BroadcastChannel") {
		t.Fatalf("expected popup HTML on MISSING_OAUTH_STATE with ?popup=1, got %d ct=%q body=%s", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}

	// Test OAuth popup error message capping (200 chars) & </script> + \u2028 escaping.
	rec = httptest.NewRecorder()
	mounted.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/glink/account/connect?popup=1", nil))
	var ck *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == glink.DefaultOAuthCookieName {
			ck = c
		}
	}
	longErr := "</script>\u2028" + strings.Repeat("X", 400)
	cbReq := httptest.NewRequest(http.MethodGet, "/api/glink/account/callback?error=access_denied&error_description="+url.QueryEscape(longErr), nil)
	cbReq.AddCookie(ck)
	rec = httptest.NewRecorder()
	mounted.ServeHTTP(rec, cbReq)
	bodyHTML := rec.Body.String()
	if strings.Contains(bodyHTML, "</script>\u2028") || strings.Contains(bodyHTML, strings.Repeat("X", 250)) {
		t.Fatalf("expected escaped & <=200-char capped popup error HTML, got %s", bodyHTML)
	}
	if !strings.Contains(bodyHTML, `\u003c/script`) {
		t.Fatalf("expected '<' escaped as \\u003c in popup HTML, got %s", bodyHTML)
	}

	// 8. M9: Strict email proof matching — empty caller.Email MUST NOT reuse stored proof!
	proofEnc, _ := cryptoHelper.EncryptEmailProof("usr_empty_email", "proof_secret")
	_ = store.UpsertEmailProof(context.Background(), glink.EmailProofRecord{
		OwnerID:   "usr_empty_email",
		Email:     "old@example.com",
		ProofEnc:  proofEnc,
		ExpiresAt: getNow().Add(time.Hour),
	})
	caller = &glink.Caller{UserID: "usr_empty_email", Email: "", EmailVerified: false}
	rec = httptest.NewRecorder()
	mounted.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/glink/status", nil))
	var st glink.StatusResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if st.EmailVerified || st.CanReport {
		t.Fatalf("empty caller.Email must NEVER reuse stored email proof, got %+v", st)
	}

	// 9. H3: callbackURL ignores X-Forwarded-Host / X-Forwarded-Proto by default (TrustProxyHeaders=false)
	// and seals RedirectURI into OAuthStatePayload!
	noBaseSvc, err := glink.NewService(glink.Config{
		BaseURL:          srv.URL,
		APIKey:           mock.apiKey,
		ProjectID:        "proj_1",
		EncryptionSecret: "no-public-base-url-secret-32-bytes-min!",
		Now:              getNow,
		ResolveIdentity: func(r *http.Request) (*glink.Caller, error) {
			return &glink.Caller{UserID: "usr_proxy", Email: "p@example.com", EmailVerified: true}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewService no PublicBaseURL: %v", err)
	}
	connectReq := httptest.NewRequest(http.MethodGet, "http://realhost.internal/api/glink/account/connect", nil)
	connectReq.Header.Set("X-Forwarded-Host", "evil.attacker.com")
	connectReq.Header.Set("X-Forwarded-Proto", "https")
	rec = httptest.NewRecorder()
	noBaseSvc.Handler().ServeHTTP(rec, connectReq)
	if rec.Code != http.StatusFound {
		t.Fatalf("connect: %d %s", rec.Code, rec.Body.String())
	}
	authLoc, _ := url.Parse(rec.Header().Get("Location"))
	gotRedirectURI := authLoc.Query().Get("redirect_uri")
	if gotRedirectURI != "http://realhost.internal/api/glink/account/callback" {
		t.Fatalf("expected X-Forwarded-* ignored when TrustProxyHeaders=false, got redirect_uri=%q", gotRedirectURI)
	}
	var proxyCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == glink.DefaultOAuthCookieName {
			proxyCookie = c
		}
	}
	if proxyCookie == nil || proxyCookie.Secure {
		t.Fatalf("expected Secure=false when TLS=nil and TrustProxyHeaders=false, got %+v", proxyCookie)
	}
	// On callback, even if Host header changes, the sealed RedirectURI from /connect is reused!
	cbReq2 := httptest.NewRequest(http.MethodGet, "http://spoofed.host/api/glink/account/callback?code=valid_auth_code&state="+url.QueryEscape(authLoc.Query().Get("state")), nil)
	cbReq2.AddCookie(proxyCookie)
	rec = httptest.NewRecorder()
	noBaseSvc.Handler().ServeHTTP(rec, cbReq2)
	if rec.Code != http.StatusFound {
		t.Fatalf("callback with sealed redirect_uri: %d %s", rec.Code, rec.Body.String())
	}
	mock.mu.Lock()
	if mock.lastOAuthRedirect != "http://realhost.internal/api/glink/account/callback" {
		t.Fatalf("expected sealed RedirectURI reused on callback, got %q", mock.lastOAuthRedirect)
	}
	mock.mu.Unlock()
}

func TestReleaseChannelsForwardingAndValidation(t *testing.T) {
	var (
		mu       sync.Mutex
		reqPaths []string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") != "glk_chan_test" {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/api/external/changelogs" {
			mu.Lock()
			reqPaths = append(reqPaths, r.URL.RequestURI())
			mu.Unlock()
			ch := r.URL.Query().Get("channel")
			if ch == "" {
				ch = "default"
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode([]glink.Changelog{
				{
					ID:          "chg_" + ch,
					Title:       "Release for " + ch,
					Slug:        "rel-" + ch,
					PublishedAt: time.Now().UTC(),
					URL:         "https://glink.so/kitze/artisto/changelog/rel-" + ch,
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer upstream.Close()

	svc, err := glink.NewService(glink.Config{
		BaseURL:     upstream.URL,
		APIKey:      "glk_chan_test",
		Username:    "kitze",
		ProjectSlug: "artisto",
		ResolveIdentity: func(r *http.Request) (*glink.Caller, error) {
			return &glink.Caller{UserID: "usr_1", Email: "u@example.com", EmailVerified: true}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// 1. Valid channel/app/mode forwarded cleanly to upstream
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/glink/changelogs?channel=beta_1.2&app=desktop-mac&mode=exact&limit=25", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	var resp glink.ChangelogsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(resp.Changelogs) != 1 || resp.Changelogs[0].ID != "chg_beta_1.2" {
		t.Fatalf("unexpected changelogs: %+v", resp.Changelogs)
	}

	// 2. Different channel uses separate cache bucket and hits upstream with new query params
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/glink/changelogs?channel=stable&visibilityMode=cumulative", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for stable, got %d %s", rec.Code, rec.Body.String())
	}
	var respStable glink.ChangelogsResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &respStable)
	if len(respStable.Changelogs) != 1 || respStable.Changelogs[0].ID != "chg_stable" {
		t.Fatalf("expected separate cache entry for stable, got %+v", respStable.Changelogs)
	}

	mu.Lock()
	gotPaths := append([]string(nil), reqPaths...)
	mu.Unlock()
	if len(gotPaths) != 2 {
		t.Fatalf("expected 2 upstream changelog fetches, got %d: %v", len(gotPaths), gotPaths)
	}
	u0, _ := url.Parse(gotPaths[0])
	if u0.Query().Get("channel") != "beta_1.2" || u0.Query().Get("app") != "desktop-mac" || u0.Query().Get("mode") != "exact" || u0.Query().Get("limit") != "25" {
		t.Fatalf("unexpected first upstream query: %q", gotPaths[0])
	}
	u1, _ := url.Parse(gotPaths[1])
	if u1.Query().Get("channel") != "stable" || u1.Query().Get("mode") != "cumulative" {
		t.Fatalf("unexpected second upstream query: %q", gotPaths[1])
	}

	// 3. Invalid channel/app/mode rejected with 400 before calling upstream
	invalidQueries := []string{
		"/api/glink/changelogs?channel=../evil",
		"/api/glink/changelogs?channel=..",
		"/api/glink/changelogs?channel=bad%20space",
		"/api/glink/changelogs?channel=" + strings.Repeat("a", 65),
		"/api/glink/changelogs?app=bad/app",
		"/api/glink/changelogs?mode=bogus",
	}
	for _, path := range invalidQueries {
		rec = httptest.NewRecorder()
		svc.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s expected 400, got %d %s", path, rec.Code, rec.Body.String())
		}
	}

	// 4. Widget embed-url supports channel/app/mode/switcher
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/glink/embed-url?kind=widget&channel=beta&app=mac&mode=exact&switcher=false&authenticated=0", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("embed-url expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	var embedResp glink.EmbedURLResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &embedResp)
	eu, err := url.Parse(embedResp.URL)
	if err != nil {
		t.Fatalf("parse embed url: %v", err)
	}
	if eu.Query().Get("channel") != "beta" || eu.Query().Get("app") != "mac" || eu.Query().Get("mode") != "exact" || eu.Query().Get("switcher") != "false" {
		t.Fatalf("unexpected widget embed URL: %q", embedResp.URL)
	}
}

func TestNewsletterSubscribeClientAndHandler(t *testing.T) {
	var (
		mu             sync.Mutex
		receivedBodies []glink.NewsletterSubscribeInput
		sawAPIKey      bool
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/public/newsletter/subscribe" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("x-api-key") != "" {
			mu.Lock()
			sawAPIKey = true
			mu.Unlock()
		}
		var in glink.NewsletterSubscribeInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, `{"error":"bad json"}`, http.StatusBadRequest)
			return
		}
		mu.Lock()
		receivedBodies = append(receivedBodies, in)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(glink.NewsletterSubscribeResponse{
			OK:      true,
			Status:  "pending_confirmation",
			Message: "Check your inbox to confirm.",
		})
	}))
	defer upstream.Close()

	// 1. Direct Client.SubscribeNewsletter forwards cleanly without x-api-key
	client := glink.NewClient(glink.ClientConfig{
		BaseURL: upstream.URL,
		APIKey:  "glk_secret_must_not_leak",
	})
	clientResp, err := client.SubscribeNewsletter(context.Background(), glink.NewsletterSubscribeInput{
		Username:    "kitze",
		ProjectSlug: "artisto",
		Email:       "Alice@Example.com",
		FirstName:   "Alice",
	})
	if err != nil {
		t.Fatalf("Client.SubscribeNewsletter: %v", err)
	}
	if !clientResp.OK || clientResp.Status != "pending_confirmation" {
		t.Fatalf("unexpected client response: %+v", clientResp)
	}
	mu.Lock()
	if sawAPIKey {
		mu.Unlock()
		t.Fatal("Client.SubscribeNewsletter must NEVER send x-api-key to /api/public/newsletter/subscribe")
	}
	mu.Unlock()

	// 2. BFF handler enforces CSRF, ignores spoofed project/username, and rate-limits
	now := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
	svc, err := glink.NewService(glink.Config{
		BaseURL:       upstream.URL,
		Username:      "kitze",
		ProjectSlug:   "artisto",
		PublicBaseURL: "https://artisto.app",
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// CSRF rejection: missing X-Requested-With & non-JSON content-type
	req := httptest.NewRequest(http.MethodPost, "/api/glink/newsletter/subscribe", strings.NewReader(`{"email":"bob@example.com"}`))
	req.Header.Set("Content-Type", "text/plain")
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 CSRF rejection, got %d %s", rec.Code, rec.Body.String())
	}

	// CSRF rejection: cross-site Origin mismatch
	req = httptest.NewRequest(http.MethodPost, "/api/glink/newsletter/subscribe", strings.NewReader(`{"email":"bob@example.com"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "glink")
	req.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Origin mismatch, got %d %s", rec.Code, rec.Body.String())
	}

	// Invalid email rejected with 400
	req = httptest.NewRequest(http.MethodPost, "/api/glink/newsletter/subscribe", strings.NewReader(`{"email":"not-an-email"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "glink")
	req.Header.Set("Origin", "https://artisto.app")
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid email, got %d %s", rec.Code, rec.Body.String())
	}

	// Valid anonymous subscription succeeds and ignores spoofed username/projectSlug in body
	req = httptest.NewRequest(http.MethodPost, "/api/glink/newsletter/subscribe", strings.NewReader(`{"username":"evil","projectSlug":"other","email":"bob@example.com","firstName":"Bob","honeypot":""}`))
	req.RemoteAddr = "203.0.113.10:12345"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "glink")
	req.Header.Set("Origin", "https://artisto.app")
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 subscribe, got %d %s", rec.Code, rec.Body.String())
	}

	mu.Lock()
	last := receivedBodies[len(receivedBodies)-1]
	mu.Unlock()
	if last.Username != "kitze" || last.ProjectSlug != "artisto" || last.Email != "bob@example.com" || last.FirstName != "Bob" {
		t.Fatalf("unexpected forwarded subscribe payload: %+v", last)
	}

	// Immediate repeat for same email hits 60s cooldown -> 429 + Retry-After
	req = httptest.NewRequest(http.MethodPost, "/api/glink/newsletter/subscribe", strings.NewReader(`{"email":"bob@example.com"}`))
	req.RemoteAddr = "203.0.113.11:12345"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "glink")
	req.Header.Set("Origin", "https://artisto.app")
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 email cooldown, got %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429 response")
	}
}

func TestNewsletterLimiterRespectsTrustProxyHeaders(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"status":"subscribed"}`))
	}))
	defer upstream.Close()

	now := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)

	// 1. TrustProxyHeaders=false (default): spoofed X-Forwarded-For / X-Real-IP are ignored,
	//    so 11 requests from the same RemoteAddr with distinct spoofed headers hit 429 on #11.
	svcNoProxy, err := glink.NewService(glink.Config{
		BaseURL:           upstream.URL,
		APIKey:            "glk_test_key",
		EncryptionSecret:  "newsletter-proxy-secret-32-bytes!",
		Username:          "kitze",
		ProjectSlug:       "artisto",
		PublicBaseURL:     "https://artisto.app",
		TrustProxyHeaders: false,
		Now:               func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService no-proxy: %v", err)
	}

	for i := 0; i < 10; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/glink/newsletter/subscribe",
			strings.NewReader(fmt.Sprintf(`{"email":"user%d@example.com"}`, i)))
		req.RemoteAddr = "198.51.100.42:50000"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Requested-With", "glink")
		req.Header.Set("Origin", "https://artisto.app")
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("203.0.113.%d", i+1))
		req.Header.Set("X-Real-IP", fmt.Sprintf("203.0.113.%d", i+100))
		rec := httptest.NewRecorder()
		svcNoProxy.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("no-proxy attempt %d = %d, want 200 (%s)", i+1, rec.Code, rec.Body.String())
		}
	}
	req11 := httptest.NewRequest(http.MethodPost, "/api/glink/newsletter/subscribe", strings.NewReader(`{"email":"user10@example.com"}`))
	req11.RemoteAddr = "198.51.100.42:50001"
	req11.Header.Set("Content-Type", "application/json")
	req11.Header.Set("X-Requested-With", "glink")
	req11.Header.Set("Origin", "https://artisto.app")
	req11.Header.Set("X-Forwarded-For", "203.0.113.250")
	req11.Header.Set("X-Real-IP", "203.0.113.251")
	rec11 := httptest.NewRecorder()
	svcNoProxy.ServeHTTP(rec11, req11)
	if rec11.Code != http.StatusTooManyRequests {
		t.Fatalf("TrustProxyHeaders=false allowed XFF bypass on 11th request: got %d (%s)", rec11.Code, rec11.Body.String())
	}

	// 2. TrustProxyHeaders=true: uses rightmost X-Forwarded-For across multiple header lines,
	//    so spoofing leftmost/first XFF header cannot bypass the 10-per-IP limit.
	svcProxy, err := glink.NewService(glink.Config{
		BaseURL:           upstream.URL,
		APIKey:            "glk_test_key",
		EncryptionSecret:  "newsletter-proxy-secret-32-bytes!",
		Username:          "kitze",
		ProjectSlug:       "artisto",
		PublicBaseURL:     "https://artisto.app",
		TrustProxyHeaders: true,
		Now:               func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService proxy: %v", err)
	}

	for i := 0; i < 10; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/glink/newsletter/subscribe",
			strings.NewReader(fmt.Sprintf(`{"email":"proxy%d@example.com"}`, i)))
		req.RemoteAddr = "127.0.0.1:8080"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Requested-With", "glink")
		req.Header.Set("Origin", "https://artisto.app")
		req.Header.Add("X-Forwarded-For", fmt.Sprintf("10.0.0.%d", i+1))
		req.Header.Add("X-Forwarded-For", "198.51.100.77")
		rec := httptest.NewRecorder()
		svcProxy.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("proxy attempt %d = %d, want 200 (%s)", i+1, rec.Code, rec.Body.String())
		}
	}
	reqProxy11 := httptest.NewRequest(http.MethodPost, "/api/glink/newsletter/subscribe", strings.NewReader(`{"email":"proxy10@example.com"}`))
	reqProxy11.RemoteAddr = "127.0.0.1:8080"
	reqProxy11.Header.Set("Content-Type", "application/json")
	reqProxy11.Header.Set("X-Requested-With", "glink")
	reqProxy11.Header.Set("Origin", "https://artisto.app")
	reqProxy11.Header.Add("X-Forwarded-For", "10.0.0.99")
	reqProxy11.Header.Add("X-Forwarded-For", "198.51.100.77")
	recProxy11 := httptest.NewRecorder()
	svcProxy.ServeHTTP(recProxy11, reqProxy11)
	if recProxy11.Code != http.StatusTooManyRequests {
		t.Fatalf("TrustProxyHeaders=true allowed multi-header XFF bypass: got %d (%s)", recProxy11.Code, recProxy11.Body.String())
	}
}
