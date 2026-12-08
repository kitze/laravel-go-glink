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
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func TestDesktopOTPAuthLifecycleAndRateLimiting(t *testing.T) {
	mock, srv := newMockGlinkServer(t)
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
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

	// 1. EnableDesktopAuth=false (default) MUST reject /desktop/auth/* with 404.
	webOnlySvc, err := glink.NewService(glink.Config{
		BaseURL:          srv.URL,
		APIKey:           mock.apiKey,
		EncryptionSecret: "desktop-test-encryption-secret-32-bytes!",
		Store:            store,
		Now:              getNow,
	})
	if err != nil {
		t.Fatalf("NewService webOnly: %v", err)
	}
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/glink/desktop/auth/start", `{"email":"alice@example.com"}`},
		{http.MethodPost, "/api/glink/desktop/auth/confirm", `{"challengeId":"chal_1","email":"alice@example.com","code":"123456"}`},
		{http.MethodDelete, "/api/glink/desktop/auth", ``},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		webOnlySvc.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound && rec.Code != http.StatusForbidden {
			t.Fatalf("expected 404/403 when EnableDesktopAuth=false for %s %s, got %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// 2. EnableDesktopAuth=true desktop service (even without ResolveIdentity!).
	svc, err := glink.NewService(glink.Config{
		BaseURL:                srv.URL,
		APIKey:                 mock.apiKey,
		ProjectID:              "proj_1",
		Username:               "kitze",
		ProjectSlug:            "sotto",
		SourceApp:              "sotto",
		EncryptionSecret:       "desktop-test-encryption-secret-32-bytes!",
		PublicBaseURL:          "https://releaseflow.kitze.casa",
		EnableDesktopAuth:      true,
		AllowedDeepLinkSchemes: []string{"sotto", "supermac"},
		AllowDesktopCORS:       true,
		Store:                  store,
		Now:                    getNow,
	})
	if err != nil {
		t.Fatalf("NewService desktop: %v", err)
	}

	rt := routing.New()
	glink.Mount(rt, svc)
	wh, err := rt.Handler()
	if err != nil {
		t.Fatalf("rt.Handler: %v", err)
	}
	mounted := &web.Kernel{Handler: wh}

	// Invalid email rejected 400.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/glink/desktop/auth/start", strings.NewReader(`{"email":"not-an-email"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "198.51.100.10:12345"
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid email, got %d %s", rec.Code, rec.Body.String())
	}

	// Start OTP challenge -> 200.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/glink/desktop/auth/start", strings.NewReader(`{"email":"Alice@Example.com","deviceName":"MacBook Pro"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "198.51.100.10:12345"
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("desktop/auth/start: %d %s", rec.Code, rec.Body.String())
	}
	var startResp glink.VerifyStartResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &startResp)
	if startResp.ChallengeID != "chal_1" || startResp.ResendAfterSeconds != 60 {
		t.Fatalf("unexpected startResp: %+v", startResp)
	}

	// Immediate second start for same email -> 429 RATE_LIMITED with Retry-After!
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/glink/desktop/auth/start", strings.NewReader(`{"email":"alice@example.com"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "198.51.100.11:12345" // different IP, same email
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "RATE_LIMITED") || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 email cooldown, got %d Retry-After=%q %s", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}

	// Per-IP 10/hr rate limit across distinct emails.
	for i := 1; i <= 9; i++ {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, "/api/glink/desktop/auth/start", strings.NewReader(fmt.Sprintf(`{"email":"u%d@example.com"}`, i)))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "198.51.100.10:12345"
		mounted.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for IP attempt %d, got %d %s", i+1, rec.Code, rec.Body.String())
		}
	}
	// 11th request from same IP within 1 hour -> 429!
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/glink/desktop/auth/start", strings.NewReader(`{"email":"u10@example.com"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "198.51.100.10:12345"
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 11th IP request within 1h, got %d %s", rec.Code, rec.Body.String())
	}

	// Wrong code on confirm -> 400.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/glink/desktop/auth/confirm", strings.NewReader(`{"challengeId":"chal_1","email":"alice@example.com","code":"000000"}`))
	req.Header.Set("Content-Type", "application/json")
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for wrong OTP code, got %d %s", rec.Code, rec.Body.String())
	}

	// Correct code -> mints glk_desk_ token & deterministic ownerId!
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/glink/desktop/auth/confirm", strings.NewReader(`{"challengeId":"chal_1","email":"Alice@Example.com","code":"123456","deviceName":"MacBook Pro"}`))
	req.Header.Set("Content-Type", "application/json")
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("desktop/auth/confirm: %d %s", rec.Code, rec.Body.String())
	}
	var confirmResp glink.DesktopAuthConfirmResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &confirmResp)
	if !strings.HasPrefix(confirmResp.Token, glink.DesktopTokenPrefix) {
		t.Fatalf("expected glk_desk_ prefix, got %q", confirmResp.Token)
	}
	expectedOwner := "desk:" + glink.SHA256Hex("alice@example.com")[:32]
	if confirmResp.OwnerID != expectedOwner || confirmResp.Email != "alice@example.com" {
		t.Fatalf("unexpected confirmResp: %+v (want owner=%q)", confirmResp, expectedOwner)
	}

	doDesktop := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+confirmResp.Token)
		r.Header.Set("Origin", "app://sotto")
		r.Header.Set("Sec-Fetch-Site", "cross-site")
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		rr := httptest.NewRecorder()
		mounted.ServeHTTP(rr, r)
		return rr
	}

	// GET /status with glk_desk_ Bearer -> 200, verified & canReport=true, CORS reflected!
	rec = doDesktop(http.MethodGet, "/api/glink/status", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /status with glk_desk_: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "app://sotto" {
		t.Fatalf("expected Desktop CORS header reflected for app://sotto, got %q", rec.Header().Get("Access-Control-Allow-Origin"))
	}
	if rec.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("expected NO Access-Control-Allow-Credentials on desktop CORS, got %q", rec.Header().Get("Access-Control-Allow-Credentials"))
	}
	var st glink.StatusResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if !st.Enabled || !st.EmailVerified || !st.CanReport || st.ReportingEmail != "alice@example.com" || st.UnreadChangelogs != 2 {
		t.Fatalf("unexpected status: %+v", st)
	}

	// GET /changelogs + POST /changelogs/read (manual mark-read) with cross-site Electron Origin!
	rec = doDesktop(http.MethodGet, "/api/glink/changelogs", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /changelogs: %d %s", rec.Code, rec.Body.String())
	}
	rec = doDesktop(http.MethodPost, "/api/glink/changelogs/read", `{"ids":["chg_1"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /changelogs/read with glk_desk_: %d %s", rec.Code, rec.Body.String())
	}
	rec = doDesktop(http.MethodGet, "/api/glink/status", "")
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if st.UnreadChangelogs != 1 {
		t.Fatalf("expected 1 unread changelog after mark-read, got %d", st.UnreadChangelogs)
	}

	// POST /uploads & POST /requests -> forwards decrypted X-Glink-Email-Proof while proof is unexpired!
	rec = doDesktop(http.MethodPost, "/api/glink/uploads", `{"fileName":"crash.png","fileType":"image/png","fileSize":1024}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /uploads with glk_desk_: %d %s", rec.Code, rec.Body.String())
	}
	mock.mu.Lock()
	gotProof := mock.lastEmailProof
	mock.mu.Unlock()
	if gotProof != "hmac_proof_for_alice@example.com" {
		t.Fatalf("expected X-Glink-Email-Proof forwarded on desktop upload, got %q", gotProof)
	}

	rec = doDesktop(http.MethodPost, "/api/glink/requests", `{"title":"Menu bar glitch","content":"Steps..."}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /requests with glk_desk_: %d %s", rec.Code, rec.Body.String())
	}
	rec = doDesktop(http.MethodGet, "/api/glink/requests", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Menu bar glitch") {
		t.Fatalf("GET /requests with glk_desk_: %d %s", rec.Code, rec.Body.String())
	}

	// Advance clock by 20 days -> sliding TTL refresh extends session, and expired emailProof is no longer sent.
	advance(20 * 24 * time.Hour)
	rec = doDesktop(http.MethodPost, "/api/glink/uploads", `{"fileName":"later.png","fileType":"image/png","fileSize":512}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /uploads at day 20: %d %s", rec.Code, rec.Body.String())
	}
	mock.mu.Lock()
	gotLaterProof := mock.lastEmailProof
	mock.mu.Unlock()
	if gotLaterProof != "" {
		t.Fatalf("expected expired emailProof omitted after 24h, got %q", gotLaterProof)
	}
	// Advance another 15 days (day 35 > original 30d, but within refreshed 30d window from day 20!) -> still valid!
	advance(15 * 24 * time.Hour)
	rec = doDesktop(http.MethodGet, "/api/glink/status", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected sliding TTL session still valid on day 35, got %d %s", rec.Code, rec.Body.String())
	}

	// DELETE /desktop/auth -> revokes session; subsequent requests MUST return 401!
	rec = doDesktop(http.MethodDelete, "/api/glink/desktop/auth", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("DELETE /desktop/auth: %d %s", rec.Code, rec.Body.String())
	}
	rec = doDesktop(http.MethodGet, "/api/glink/status", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after DELETE /desktop/auth revocation, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestIsTokenAuthCSRFBypassVsStrictCookieCSRF(t *testing.T) {
	mock, srv := newMockGlinkServer(t)
	store := glink.NewMemoryStore()

	svc, err := glink.NewService(glink.Config{
		BaseURL:          srv.URL,
		APIKey:           mock.apiKey,
		EncryptionSecret: "csrf-token-auth-test-secret-32-bytes!!",
		PublicBaseURL:    "https://portal.example.com",
		Store:            store,
		ResolveIdentity: func(r *http.Request) (*glink.Caller, error) {
			if r.Header.Get("X-ReleaseFlow-License-Key") == "lic_valid_123" {
				return &glink.Caller{
					UserID:        "rf:lic_123",
					Email:         "buyer@example.com",
					EmailVerified: true,
					IsTokenAuth:   true,
				}, nil
			}
			if _, err := r.Cookie("session"); err == nil {
				return &glink.Caller{
					UserID:        "web_usr_1",
					Email:         "web@example.com",
					EmailVerified: true,
					IsTokenAuth:   false,
				}, nil
			}
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// 1. Token-authenticated desktop caller bypasses Sec-Fetch-Site & Origin checks!
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/glink/changelogs/read", strings.NewReader(`{"ids":["chg_1"]}`))
	req.Header.Set("X-ReleaseFlow-License-Key", "lic_valid_123")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Origin", "file://")
	svc.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected IsTokenAuth=true to bypass cookie CSRF, got %d %s", rec.Code, rec.Body.String())
	}

	// 2. Cookie-authenticated caller with exact same cross-site headers is STRICTLY blocked (403 CSRF_REJECTED)!
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/glink/changelogs/read", strings.NewReader(`{"ids":["chg_1"]}`))
	req.AddCookie(&http.Cookie{Name: "session", Value: "cookie_sess_1"})
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Origin", "https://evil.example.com")
	svc.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "CSRF_REJECTED") {
		t.Fatalf("expected cookie caller to be strictly CSRF-blocked, got %d %s", rec.Code, rec.Body.String())
	}

	// 3. Cookie-authenticated caller missing X-Requested-With / JSON Content-Type is STRICTLY blocked!
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/glink/changelogs/read", strings.NewReader(`{"ids":["chg_1"]}`))
	req.AddCookie(&http.Cookie{Name: "session", Value: "cookie_sess_1"})
	req.Header.Set("Content-Type", "text/plain")
	svc.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "CSRF_REJECTED") {
		t.Fatalf("expected cookie text/plain POST to be CSRF-blocked, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestDesktopRFC8252OAuthFlowAndSecurity(t *testing.T) {
	mock, srv := newMockGlinkServer(t)
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	store := glink.NewMemoryStore()
	store.Now = func() time.Time { return now }

	// Reject dangerous scheme in Config at startup!
	if _, err := glink.NewService(glink.Config{
		BaseURL:                srv.URL,
		APIKey:                 mock.apiKey,
		EncryptionSecret:       "desktop-oauth-secret-32-bytes-minimum!",
		AllowedDeepLinkSchemes: []string{"javascript"},
	}); err == nil {
		t.Fatal("expected NewService to reject javascript in AllowedDeepLinkSchemes")
	}

	svc, err := glink.NewService(glink.Config{
		BaseURL:                srv.URL,
		APIKey:                 mock.apiKey,
		ProjectID:              "proj_1",
		EncryptionSecret:       "desktop-oauth-secret-32-bytes-minimum!",
		PublicBaseURL:          "https://releaseflow.kitze.casa",
		AllowedDeepLinkSchemes: []string{"supermac", "sotto"},
		Store:                  store,
		Now:                    func() time.Time { return now },
		ResolveIdentity: func(r *http.Request) (*glink.Caller, error) {
			switch r.Header.Get("X-Test-User") {
			case "alice":
				return &glink.Caller{UserID: "rf:lic_alice", Email: "alice@example.com", EmailVerified: true, IsTokenAuth: true}, nil
			case "bob":
				return &glink.Caller{UserID: "rf:lic_bob", Email: "bob@example.com", EmailVerified: true, IsTokenAuth: true}, nil
			default:
				// System browser has NO desktop headers or cookies!
				return nil, nil
			}
		},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	rt := routing.New()
	glink.Mount(rt, svc)
	wh, _ := rt.Handler()
	mounted := &web.Kernel{Handler: wh}

	// 1. Disallowed deepLinkScheme ("javascript", "evil", uppercase "SuperMac") -> 400 INVALID_DEEP_LINK_SCHEME!
	for _, bad := range []string{"javascript", "data", "http", "https", "evilapp", "SuperMac", "supermac://hack"} {
		rec := httptest.NewRecorder()
		body, _ := json.Marshal(map[string]string{"deepLinkScheme": bad})
		req := httptest.NewRequest(http.MethodPost, "/api/glink/desktop/oauth/start", bytes.NewReader(body))
		req.Header.Set("X-Test-User", "alice")
		req.Header.Set("Content-Type", "application/json")
		mounted.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "INVALID_DEEP_LINK_SCHEME") {
			t.Fatalf("expected 400 INVALID_DEEP_LINK_SCHEME for %q, got %d %s", bad, rec.Code, rec.Body.String())
		}
	}

	// 2. Valid POST /desktop/oauth/start with allowlisted "supermac".
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/glink/desktop/oauth/start", strings.NewReader(`{"deepLinkScheme":"supermac"}`))
	req.Header.Set("X-Test-User", "alice")
	req.Header.Set("Content-Type", "application/json")
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("desktop/oauth/start: %d %s", rec.Code, rec.Body.String())
	}
	var startResp glink.DesktopOAuthStartResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &startResp)
	if startResp.AuthorizeURL == "" || startResp.PollToken == "" {
		t.Fatalf("unexpected startResp: %+v", startResp)
	}
	authURL, err := url.Parse(startResp.AuthorizeURL)
	if err != nil {
		t.Fatalf("url.Parse authorizeUrl: %v", err)
	}
	state := authURL.Query().Get("state")
	if state == "" || authURL.Query().Get("code_challenge_method") != "S256" || authURL.Query().Get("redirect_uri") != "https://releaseflow.kitze.casa/api/glink/account/callback" {
		t.Fatalf("unexpected authorizeUrl query: %s", startResp.AuthorizeURL)
	}

	// 3. Poll while pending -> { status: "pending" } (supports both query param and X-Glink-Poll-Token header!).
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/glink/desktop/oauth/poll", nil)
	req.Header.Set("X-Test-User", "alice")
	req.Header.Set("X-Glink-Poll-Token", startResp.PollToken)
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("poll pending: %d %s", rec.Code, rec.Body.String())
	}
	var pollResp glink.DesktopOAuthPollResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &pollResp)
	if pollResp.Status != glink.DesktopOAuthStatusPending {
		t.Fatalf("expected pending, got %+v", pollResp)
	}

	// 4. Bob trying to poll Alice's pollToken -> 404 (cross-user poll blocked!).
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/glink/desktop/oauth/poll?pollToken="+url.QueryEscape(startResp.PollToken), nil)
	req.Header.Set("X-Test-User", "bob")
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when bob polls alice's pollToken, got %d %s", rec.Code, rec.Body.String())
	}

	// 5. System browser hits GET /account/callback WITHOUT any cookie or desktop auth header!
	rec = httptest.NewRecorder()
	cbReq := httptest.NewRequest(http.MethodGet, "/api/glink/account/callback?code=valid_auth_code&state="+url.QueryEscape(state), nil)
	mounted.ServeHTTP(rec, cbReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("desktop callback without cookie: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Referrer-Policy") != "no-referrer" || rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("Content-Security-Policy") != "default-src 'none'; style-src 'unsafe-inline'" {
		t.Fatalf("missing security headers on desktop callback HTML: %+v", rec.Header())
	}
	if !strings.Contains(rec.Body.String(), "Connected to Glink") || !strings.Contains(rec.Body.String(), `href="supermac://glink-connected"`) {
		t.Fatalf("unexpected desktop callback HTML: %s", rec.Body.String())
	}

	// 6. Replay of the same state MUST be rejected!
	rec = httptest.NewRecorder()
	cbReplay := httptest.NewRequest(http.MethodGet, "/api/glink/account/callback?code=valid_auth_code&state="+url.QueryEscape(state), nil)
	mounted.ServeHTTP(rec, cbReplay)
	if rec.Code == http.StatusOK {
		t.Fatalf("expected replay of consumed desktop OAuth state to be rejected, got 200 %s", rec.Body.String())
	}

	// 7. Bob still cannot poll Alice's completed pollToken!
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/glink/desktop/oauth/poll?pollToken="+url.QueryEscape(startResp.PollToken), nil)
	req.Header.Set("X-Test-User", "bob")
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when bob polls alice's completed pollToken, got %d %s", rec.Code, rec.Body.String())
	}

	// 8. Alice polls -> { status: "completed", account: { ... } }!
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/glink/desktop/oauth/poll?pollToken="+url.QueryEscape(startResp.PollToken), nil)
	req.Header.Set("X-Test-User", "alice")
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("alice poll completed: %d %s", rec.Code, rec.Body.String())
	}
	pollResp = glink.DesktopOAuthPollResponse{}
	_ = json.Unmarshal(rec.Body.Bytes(), &pollResp)
	if pollResp.Status != glink.DesktopOAuthStatusCompleted || pollResp.Account == nil || pollResp.Account.Username != "kitze" {
		t.Fatalf("expected completed with linked account, got %+v", pollResp)
	}

	// 9. Second poll on already-delivered terminal pollToken MUST return 404 (no infinite replay!).
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/glink/desktop/oauth/poll?pollToken="+url.QueryEscape(startResp.PollToken), nil)
	req.Header.Set("X-Test-User", "alice")
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on second poll after terminal delivery, got %d %s", rec.Code, rec.Body.String())
	}

	// 10. Alice's /status now shows her linked Glink account!
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/glink/status", nil)
	req.Header.Set("X-Test-User", "alice")
	mounted.ServeHTTP(rec, req)
	var st glink.StatusResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if st.GlinkAccount == nil || st.GlinkAccount.Username != "kitze" {
		t.Fatalf("expected linked GlinkAccount on alice /status, got %+v", st)
	}
}

func TestMountMultiAndOwnerScopeIsolation(t *testing.T) {
	mockSotto, srvSotto := newMockGlinkServer(t)
	mockMindy, srvMindy := newMockGlinkServer(t)
	mockMindy.mu.Lock()
	mockMindy.categories = []glink.Category{{ID: "cat_mindy", Name: "Mindy Bug"}}
	mockMindy.mu.Unlock()

	sharedStore := glink.NewMemoryStore()
	licenseResolver := func(r *http.Request) (*glink.Caller, error) {
		if r.Header.Get("X-ReleaseFlow-License-Key") == "lic_shared" {
			return &glink.Caller{
				UserID:        "rf:lic_shared",
				Email:         "kitze@example.com",
				EmailVerified: true,
				IsTokenAuth:   true,
			}, nil
		}
		return nil, nil
	}

	sottoSvc, err := glink.NewService(glink.Config{
		BaseURL:                srvSotto.URL,
		APIKey:                 mockSotto.apiKey,
		ProjectID:              "proj_sotto",
		Username:               "kitze",
		ProjectSlug:            "sotto",
		SourceApp:              "sotto",
		OwnerScope:             "kitze/sotto:",
		EncryptionSecret:       "multi-app-shared-secret-32-bytes-minimum!",
		PublicBaseURL:          "https://releaseflow.kitze.casa",
		EnableDesktopAuth:      true,
		AllowedDeepLinkSchemes: []string{"sotto"},
		Store:                  sharedStore,
		ResolveIdentity:        licenseResolver,
	})
	if err != nil {
		t.Fatalf("NewService sotto: %v", err)
	}

	mindySvc, err := glink.NewService(glink.Config{
		BaseURL:                srvMindy.URL,
		APIKey:                 mockMindy.apiKey,
		ProjectID:              "proj_mindy",
		Username:               "kitze",
		ProjectSlug:            "mindy",
		SourceApp:              "mindy",
		OwnerScope:             "kitze/mindy:",
		EncryptionSecret:       "multi-app-shared-secret-32-bytes-minimum!",
		PublicBaseURL:          "https://releaseflow.kitze.casa",
		EnableDesktopAuth:      true,
		AllowedDeepLinkSchemes: []string{"mindy"},
		Store:                  sharedStore,
		ResolveIdentity:        licenseResolver,
	})
	if err != nil {
		t.Fatalf("NewService mindy: %v", err)
	}

	resolver := func(_ context.Context, username, slug string) (*glink.Service, error) {
		switch username + "/" + slug {
		case "kitze/sotto":
			return sottoSvc, nil
		case "kitze/mindy":
			return mindySvc, nil
		default:
			return nil, nil
		}
	}

	rt := routing.New()
	glink.MountMulti(rt, "/api/glink", resolver)
	wh, err := rt.Handler()
	if err != nil {
		t.Fatalf("rt.Handler MountMulti: %v", err)
	}
	mounted := &web.Kernel{Handler: wh}

	// Unknown project -> 404 PROJECT_NOT_FOUND.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/glink/kitze/unknown/status", nil)
	req.Header.Set("X-ReleaseFlow-License-Key", "lic_shared")
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "PROJECT_NOT_FOUND") {
		t.Fatalf("expected 404 PROJECT_NOT_FOUND, got %d %s", rec.Code, rec.Body.String())
	}

	// Mark chg_1 read on sotto ONLY -> mindy MUST still have 2 unread changelogs!
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/glink/kitze/sotto/changelogs/read", strings.NewReader(`{"ids":["chg_1"]}`))
	req.Header.Set("X-ReleaseFlow-License-Key", "lic_shared")
	req.Header.Set("Content-Type", "application/json")
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("sotto mark-read: %d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/glink/kitze/sotto/status", nil)
	req.Header.Set("X-ReleaseFlow-License-Key", "lic_shared")
	mounted.ServeHTTP(rec, req)
	var sottoSt glink.StatusResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &sottoSt)
	if sottoSt.UnreadChangelogs != 1 {
		t.Fatalf("expected sotto unread=1, got %+v", sottoSt)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/glink/kitze/mindy/status", nil)
	req.Header.Set("X-ReleaseFlow-License-Key", "lic_shared")
	mounted.ServeHTTP(rec, req)
	var mindySt glink.StatusResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &mindySt)
	if mindySt.UnreadChangelogs != 2 || len(mindySt.Categories) != 1 || mindySt.Categories[0].ID != "cat_mindy" {
		t.Fatalf("expected mindy isolated unread=2 & mindy categories, got %+v", mindySt)
	}

	// Desktop OTP token minted for sotto MUST NOT work on mindy!
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/glink/kitze/sotto/desktop/auth/confirm", strings.NewReader(`{"challengeId":"chal_1","email":"free@example.com","code":"123456"}`))
	req.Header.Set("Content-Type", "application/json")
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("sotto desktop confirm: %d %s", rec.Code, rec.Body.String())
	}
	var sottoDesk glink.DesktopAuthConfirmResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &sottoDesk)
	if !strings.HasPrefix(sottoDesk.OwnerID, "kitze/sotto:desk:") {
		t.Fatalf("expected scoped ownerId kitze/sotto:desk:..., got %q", sottoDesk.OwnerID)
	}

	// Works on sotto...
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/glink/kitze/sotto/status", nil)
	req.Header.Set("Authorization", "Bearer "+sottoDesk.Token)
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("sotto token on sotto: %d %s", rec.Code, rec.Body.String())
	}

	// ...rejected 401 on mindy!
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/glink/kitze/mindy/status", nil)
	req.Header.Set("Authorization", "Bearer "+sottoDesk.Token)
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected sotto desktop token rejected 401 on mindy, got %d %s", rec.Code, rec.Body.String())
	}

	// Desktop OAuth under MountMulti automatically builds per-project redirect_uri (/api/glink/kitze/sotto/account/callback)!
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/glink/kitze/sotto/desktop/oauth/start", strings.NewReader(`{"deepLinkScheme":"sotto"}`))
	req.Header.Set("Authorization", "Bearer "+sottoDesk.Token)
	req.Header.Set("Content-Type", "application/json")
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("sotto desktop oauth start: %d %s", rec.Code, rec.Body.String())
	}
	var oauthStart glink.DesktopOAuthStartResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &oauthStart)
	u, _ := url.Parse(oauthStart.AuthorizeURL)
	if got := u.Query().Get("redirect_uri"); got != "https://releaseflow.kitze.casa/api/glink/kitze/sotto/account/callback" {
		t.Fatalf("expected dynamic multi-app callback redirect_uri, got %q", got)
	}
}

func TestDesktopStoreAtomicityAndBetterAuthHelper(t *testing.T) {
	store := glink.NewMemoryStore()
	now := time.Now().UTC().Truncate(time.Second)
	store.Now = func() time.Time { return now }
	ctx := context.Background()

	// Concurrent consume race -> exactly 1 succeeds.
	if err := store.CreateDesktopOAuthState(ctx, glink.DesktopOAuthState{
		StateHash:       "st_race",
		PollTokenHash:   "pt_race",
		OwnerID:         "owner_1",
		CodeVerifierEnc: "enc_ver",
		RedirectURI:     "https://app.example.com/api/glink/account/callback",
		Status:          glink.DesktopOAuthStatusPending,
		ExpiresAt:       now.Add(10 * time.Minute),
		CreatedAt:       now,
	}); err != nil {
		t.Fatalf("CreateDesktopOAuthState: %v", err)
	}

	var (
		wg       sync.WaitGroup
		consumed atomic.Int32
	)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			row, err := store.ConsumeDesktopOAuthStateByStateHash(ctx, "st_race", now)
			if err != nil {
				t.Errorf("Consume err: %v", err)
				return
			}
			if row != nil {
				consumed.Add(1)
			}
		}()
	}
	wg.Wait()
	if consumed.Load() != 1 {
		t.Fatalf("expected exactly 1 atomic consume, got %d", consumed.Load())
	}

	// NewBetterAuthIdentityResolver sets IsTokenAuth=false and propagates errors cleanly.
	baErr := errors.New("db down")
	resolver := glink.NewBetterAuthIdentityResolver(func(_ context.Context, r *http.Request) (string, string, string, bool, bool, error) {
		switch r.Header.Get("X-Mode") {
		case "ok":
			return "u_1", "a@b.com", "Alice", true, true, nil
		case "err":
			return "", "", "", false, false, baErr
		default:
			return "", "", "", false, false, nil
		}
	})
	c, err := resolver(httptest.NewRequest(http.MethodGet, "/", nil))
	if err != nil || c != nil {
		t.Fatalf("expected (nil, nil) unauthed, got (%+v, %v)", c, err)
	}
	reqOK := httptest.NewRequest(http.MethodGet, "/", nil)
	reqOK.Header.Set("X-Mode", "ok")
	c, err = resolver(reqOK)
	if err != nil || c == nil || c.UserID != "u_1" || c.IsTokenAuth {
		t.Fatalf("unexpected BetterAuth caller: %+v, %v", c, err)
	}
	reqErr := httptest.NewRequest(http.MethodGet, "/", nil)
	reqErr.Header.Set("X-Mode", "err")
	if _, err := resolver(reqErr); !errors.Is(err, baErr) {
		t.Fatalf("expected baErr, got %v", err)
	}

	// CORSMiddleware: reflects allowlisted & desktop origins; blocks evil origins on preflight; never sets credentials on desktop.
	mw := glink.CORSMiddleware([]string{"https://app.example.com"}, true)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	optReq := httptest.NewRequest(http.MethodOptions, "/api/glink/status", nil)
	optReq.Header.Set("Origin", "http://localhost:5173")
	mw.ServeHTTP(rec, optReq)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "http://localhost:5173" || rec.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("unexpected localhost preflight response: %d %+v", rec.Code, rec.Header())
	}

	rec = httptest.NewRecorder()
	evilReq := httptest.NewRequest(http.MethodOptions, "/api/glink/status", nil)
	evilReq.Header.Set("Origin", "http://localhost.evil.com")
	mw.ServeHTTP(rec, evilReq)
	if rec.Code != http.StatusForbidden || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("expected evil localhost subdomain rejected 403 without ACAO, got %d %+v", rec.Code, rec.Header())
	}
}
