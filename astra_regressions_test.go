package glink

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type failingJSONMarshaler struct{}

func (failingJSONMarshaler) MarshalJSON() ([]byte, error) {
	return nil, errors.New("intentional marshal failure")
}

func TestAstraRegressionBatchedItemStateLookupsOver500(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	ownerActivity := now.Add(-time.Minute)

	for _, total := range []int{500, 501, 1001} {
		t.Run(fmt.Sprintf("requests_%d", total), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/external/categories":
					_ = json.NewEncoder(w).Encode([]Category{{ID: "cat_1", Name: "Bug"}})
				case "/api/external/changelogs":
					_ = json.NewEncoder(w).Encode([]Changelog{})
				case "/api/external/requests":
					items := make([]RequestListItem, total)
					for i := 0; i < total; i++ {
						items[i] = RequestListItem{
							ID:                  fmt.Sprintf("req_%04d", i),
							Title:               fmt.Sprintf("Request %d", i),
							CreatedAt:           now,
							UpdatedAt:           now,
							LastOwnerActivityAt: &ownerActivity,
						}
					}
					_ = json.NewEncoder(w).Encode(items)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			store := NewMemoryStore()
			store.Now = func() time.Time { return now }
			// Mark 10 requests read (including items past the 500 and 1000 batch boundaries).
			readIDs := []string{"req_0000", "req_0499"}
			if total > 500 {
				readIDs = append(readIDs, "req_0500")
			}
			if total > 1000 {
				readIDs = append(readIDs, "req_1000")
			}
			if _, err := store.MarkRead(context.Background(), "u1", ItemKindRequest, readIDs, now); err != nil {
				t.Fatalf("MarkRead: %v", err)
			}

			svc, err := NewService(Config{
				BaseURL: srv.URL,
				APIKey:  "test_key",
				Store:   store,
				Now:     func() time.Time { return now },
			})
			if err != nil {
				t.Fatalf("NewService: %v", err)
			}

			caller := &Caller{UserID: "u1", Email: "u1@example.com", EmailVerified: true}
			wantUnread := total - len(readIDs)

			statusResp, err := svc.GetStatus(context.Background(), caller)
			if err != nil {
				t.Fatalf("GetStatus(%d): %v", total, err)
			}
			if statusResp.UnreadRequests != wantUnread {
				t.Fatalf("GetStatus UnreadRequests = %d, want %d", statusResp.UnreadRequests, wantUnread)
			}

			listResp, err := svc.ListRequests(context.Background(), caller, "all")
			if err != nil {
				t.Fatalf("ListRequests(%d): %v", total, err)
			}
			if len(listResp.Requests) != total || listResp.UnreadCount != wantUnread {
				t.Fatalf("ListRequests len=%d unread=%d, want %d / %d", len(listResp.Requests), listResp.UnreadCount, total, wantUnread)
			}
		})
	}
}

type failingAtomicDesktopStore struct {
	*MemoryStore
	failCompleteOnce atomic.Bool
	failPollOnce     atomic.Bool
	failMarkFail     atomic.Bool
}

func (f *failingAtomicDesktopStore) CompleteDesktopOAuthWithAccountLink(ctx context.Context, stateHash string, link AccountLink) error {
	if f.failCompleteOnce.Swap(false) {
		return errors.New("simulated db failure during atomic completion")
	}
	return f.MemoryStore.CompleteDesktopOAuthWithAccountLink(ctx, stateHash, link)
}

func (f *failingAtomicDesktopStore) PollDesktopOAuthStateWithAccount(ctx context.Context, pollTokenHash, ownerID string, now time.Time) (*DesktopOAuthState, *AccountLink, error) {
	if f.failPollOnce.Swap(false) {
		return nil, nil, errors.New("simulated transient account lookup failure")
	}
	return f.MemoryStore.PollDesktopOAuthStateWithAccount(ctx, pollTokenHash, ownerID, now)
}

func (f *failingAtomicDesktopStore) CompleteDesktopOAuthState(ctx context.Context, stateHash, status, errorMsg string) error {
	if status == DesktopOAuthStatusFailed && f.failMarkFail.Load() {
		return errors.New("simulated db error saving failure")
	}
	return f.MemoryStore.CompleteDesktopOAuthState(ctx, stateHash, status, errorMsg)
}

func TestAstraRegressionDesktopOAuthAtomicityAndPollRecovery(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	// 1. CompleteDesktopOAuthWithAccountLink rejects non-pending without writing AccountLink.
	mem := NewMemoryStore()
	mem.Now = func() time.Time { return now }
	if err := mem.CompleteDesktopOAuthWithAccountLink(context.Background(), "missing_state", AccountLink{
		OwnerID:     "u1",
		GlinkUserID: "g1",
		GlinkEmail:  "u1@example.com",
	}); !errors.Is(err, ErrNotPending) {
		t.Fatalf("expected ErrNotPending, got %v", err)
	}
	if link, err := mem.GetAccountLink(context.Background(), "u1"); err != nil || link != nil {
		t.Fatalf("account link must not be persisted on failed completion: (%+v, %v)", link, err)
	}

	// 2. Callback failure during atomic save leaves neither account link nor completed state committed.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/external/oauth/token" {
			_ = json.NewEncoder(w).Encode(OAuthTokenResponse{
				AccessToken:  "at_1",
				RefreshToken: "rt_1",
				ExpiresIn:    3600,
				User: GlinkAccountProfile{
					ID:       "glk_1",
					Username: "alice",
					Email:    "alice@example.com",
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer upstream.Close()

	wrapped := &failingAtomicDesktopStore{MemoryStore: NewMemoryStore()}
	wrapped.MemoryStore.Now = func() time.Time { return now }
	wrapped.failCompleteOnce.Store(true)

	var reportedOps []string
	var repMu sync.Mutex
	svc, err := NewService(Config{
		BaseURL:          upstream.URL,
		APIKey:           "key_1",
		ProjectID:        "proj_1",
		EncryptionSecret: "super-secret-encryption-key-for-tests-32b",
		PublicBaseURL:    "https://app.example.com",
		Store:            wrapped,
		Now:              func() time.Time { return now },
		OnError: func(op string, err error) {
			repMu.Lock()
			reportedOps = append(reportedOps, op)
			repMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	caller := &Caller{UserID: "u1", Email: "alice@example.com", EmailVerified: true}
	startResp, err := svc.StartDesktopOAuth(context.Background(), caller, "https://app.example.com/api/glink/account/callback", DesktopOAuthStartInput{})
	if err != nil {
		t.Fatalf("StartDesktopOAuth: %v", err)
	}
	parsedAuth, _ := url.Parse(startResp.AuthorizeURL)
	state := parsedAuth.Query().Get("state")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/glink/account/callback?code=abc&state="+url.QueryEscape(state), nil)
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on atomic save failure, got %d %s", rec.Code, rec.Body.String())
	}
	if link, _ := wrapped.GetAccountLink(context.Background(), "u1"); link != nil {
		t.Fatalf("account link leaked despite atomic completion failure: %+v", link)
	}
	repMu.Lock()
	hasCompleteOp := slices.Contains(reportedOps, "complete_desktop_oauth_account")
	repMu.Unlock()
	if !hasCompleteOp {
		t.Fatalf("expected OnError to record complete_desktop_oauth_account, got %v", reportedOps)
	}

	// 3. Transient account lookup failure during PollDesktopOAuth must NOT lose the completed result.
	startResp2, err := svc.StartDesktopOAuth(context.Background(), caller, "https://app.example.com/api/glink/account/callback", DesktopOAuthStartInput{})
	if err != nil {
		t.Fatalf("StartDesktopOAuth #2: %v", err)
	}
	parsedAuth2, _ := url.Parse(startResp2.AuthorizeURL)
	state2 := parsedAuth2.Query().Get("state")

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/glink/account/callback?code=abc&state="+url.QueryEscape(state2), nil)
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("callback #2 expected 200, got %d %s", rec.Code, rec.Body.String())
	}

	wrapped.failPollOnce.Store(true)
	if _, err := svc.PollDesktopOAuth(context.Background(), caller, startResp2.PollToken); err == nil {
		t.Fatal("expected transient error on first poll")
	}
	// Second poll after DB recovery must succeed and return the completed account!
	pollResp, err := svc.PollDesktopOAuth(context.Background(), caller, startResp2.PollToken)
	if err != nil {
		t.Fatalf("second poll after transient failure failed: %v", err)
	}
	if pollResp.Status != DesktopOAuthStatusCompleted || pollResp.Account == nil || pollResp.Account.ID != "glk_1" {
		t.Fatalf("unexpected recovered poll response: %+v", pollResp)
	}
	// Third poll must now fail as already delivered.
	if _, err := svc.PollDesktopOAuth(context.Background(), caller, startResp2.PollToken); err == nil {
		t.Fatal("expected delivered poll token to be rejected on replay")
	}
}

func TestAstraRegressionDesktopOAuthFailurePersistenceAndCanceledContext(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	// 1. Canceled request context must still persist failed OAuth state.
	mem := NewMemoryStore()
	mem.Now = func() time.Time { return now }
	svc, err := NewService(Config{
		BaseURL:          "https://glink.example.com",
		APIKey:           "key_1",
		ProjectID:        "proj_1",
		EncryptionSecret: "super-secret-encryption-key-for-tests-32b",
		PublicBaseURL:    "https://app.example.com",
		Store:            mem,
		Now:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	caller := &Caller{UserID: "u1", Email: "alice@example.com", EmailVerified: true}
	startResp, err := svc.StartDesktopOAuth(context.Background(), caller, "https://app.example.com/api/glink/account/callback", DesktopOAuthStartInput{})
	if err != nil {
		t.Fatal(err)
	}
	parsedAuth, _ := url.Parse(startResp.AuthorizeURL)
	state := parsedAuth.Query().Get("state")

	row, err := mem.ConsumeDesktopOAuthStateByStateHash(context.Background(), SHA256Hex(state), now)
	if err != nil || row == nil {
		t.Fatalf("ConsumeDesktopOAuthStateByStateHash: (%+v, %v)", row, err)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/glink/account/callback?error=access_denied&state="+url.QueryEscape(state), nil).WithContext(canceledCtx)
	svc.handleDesktopOAuthCallback(rec, req, row, now)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for access_denied, got %d", rec.Code)
	}
	pollResp, err := svc.PollDesktopOAuth(context.Background(), caller, startResp.PollToken)
	if err != nil || pollResp.Status != DesktopOAuthStatusFailed {
		t.Fatalf("expected failed status persisted despite canceled ctx: (%+v, %v)", pollResp, err)
	}

	// 2. Store error while persisting failed state must not be swallowed.
	wrapped := &failingAtomicDesktopStore{MemoryStore: NewMemoryStore()}
	wrapped.MemoryStore.Now = func() time.Time { return now }
	wrapped.failMarkFail.Store(true)
	var gotOp string
	svc2, err := NewService(Config{
		BaseURL:          "https://glink.example.com",
		APIKey:           "key_1",
		ProjectID:        "proj_1",
		EncryptionSecret: "super-secret-encryption-key-for-tests-32b",
		PublicBaseURL:    "https://app.example.com",
		Store:            wrapped,
		Now:              func() time.Time { return now },
		OnError: func(op string, _ error) {
			gotOp = op
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	startResp2, err := svc2.StartDesktopOAuth(context.Background(), caller, "https://app.example.com/api/glink/account/callback", DesktopOAuthStartInput{})
	if err != nil {
		t.Fatal(err)
	}
	parsedAuth2, _ := url.Parse(startResp2.AuthorizeURL)
	state2 := parsedAuth2.Query().Get("state")

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/glink/account/callback?error=access_denied&state="+url.QueryEscape(state2), nil)
	svc2.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when CompleteDesktopOAuthState fails, got %d", rec.Code)
	}
	if gotOp != "complete_desktop_oauth_failed" {
		t.Fatalf("OnError op = %q, want complete_desktop_oauth_failed", gotOp)
	}
}

func TestAstraRegressionSingleflightCacheNeverOverwritesNewerData(t *testing.T) {
	t.Parallel()

	var (
		clockMu sync.Mutex
		now     = time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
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

	var fetchCount atomic.Int32
	flight1Started := make(chan struct{})
	releaseFlight1 := make(chan struct{})

	client := NewClient(ClientConfig{
		BaseURL:              "https://glink.example.com",
		APIKey:               "test_key",
		CacheTTL:             10 * time.Second,
		StaleWhileRevalidate: -1,
		Now:                  getNow,
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				n := fetchCount.Add(1)
				if n == 1 {
					close(flight1Started)
					<-releaseFlight1
					body := `[{"id":"v1","name":"Old"}]`
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(body)),
					}, nil
				}
				body := `[{"id":"v2","name":"New"}]`
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(body)),
				}, nil
			}),
		},
	})

	// Launch two concurrent callers on flight 1.
	var wg sync.WaitGroup
	wg.Add(2)
	for i := 0; i < 2; i++ {
		go func() {
			defer wg.Done()
			cats, err := client.ListCategories(context.Background())
			if err != nil || len(cats) != 1 || cats[0].ID != "v1" {
				t.Errorf("flight 1 got (%+v, %v)", cats, err)
			}
		}()
	}
	<-flight1Started
	time.Sleep(15 * time.Millisecond)
	close(releaseFlight1)
	wg.Wait()

	// Expire cache and trigger flight 2 -> must populate v2 and never be overwritten by v1.
	advance(30 * time.Second)
	cats, err := client.ListCategories(context.Background())
	if err != nil || len(cats) != 1 || cats[0].ID != "v2" {
		t.Fatalf("flight 2 got (%+v, %v), want v2", cats, err)
	}
	// Cached read must return v2 without another fetch.
	catsCached, err := client.ListCategories(context.Background())
	if err != nil || len(catsCached) != 1 || catsCached[0].ID != "v2" {
		t.Fatalf("cached read got (%+v, %v), want v2", catsCached, err)
	}
	if got := fetchCount.Load(); got != 2 {
		t.Fatalf("upstream fetch count = %d, want 2", got)
	}
}

func TestAstraRegressionChangelogMutationInputValidation(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/external/changelogs" {
			_ = json.NewEncoder(w).Encode([]Changelog{
				{ID: "chg_1", Title: "Release 1"},
				{ID: "chg_2", Title: "Release 2"},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer upstream.Close()

	svc, err := NewService(Config{
		BaseURL:          upstream.URL,
		APIKey:           "key_1",
		DisableCSRFCheck: true,
		ResolveIdentity: func(*http.Request) (*Caller, error) {
			return &Caller{UserID: "u1", Email: "u1@example.com", EmailVerified: true}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	badPayloads := []struct {
		name string
		body string
	}{
		{"unknown field", `{"id":"chg_1"}`},
		{"null body", `null`},
		{"null ids", `{"ids":null}`},
		{"blank ids", `{"ids":["", "   "]}`},
		{"all false", `{"all":false}`},
		{"ids and all true", `{"ids":["chg_1"],"all":true}`},
		{"concatenated json", `{"ids":["chg_1"]}{"ids":["chg_2"]}`},
	}

	for _, tc := range badPayloads {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/glink/changelogs/read", strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		svc.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: got status %d (%s), want 400", tc.name, rec.Code, rec.Body.String())
		}
	}

	// Verify none of the malformed requests marked any changelogs read.
	chResp, err := svc.ListChangelogs(context.Background(), &Caller{UserID: "u1"}, 10)
	if err != nil || chResp.UnreadCount != 2 {
		t.Fatalf("malformed requests mutated changelog state: (%+v, %v)", chResp, err)
	}

	// Intentional bulk mark-all via explicit {"ids":[]} or {"all":true} works.
	for _, body := range []string{`{"ids":[]}`, `{"all":true}`, `{}`} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/glink/changelogs/seen", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		svc.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("bulk seen %s failed: %d %s", body, rec.Code, rec.Body.String())
		}
	}
}

func TestAstraRegressionStrictJSONDecodersAndNullResponses(t *testing.T) {
	t.Parallel()

	// 1. Incoming BFF JSON: concatenated docs, trailing garbage, exact limit, and limit+1 -> 413.
	var dst map[string]string
	reqConcat := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"a":"1"}{"b":"2"}`))
	if err := decodeBFFJSON(reqConcat, &dst); err == nil {
		t.Fatal("expected concatenated JSON to be rejected")
	}
	reqTrailing := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"a":"1"} garbage`))
	if err := decodeBFFJSON(reqTrailing, &dst); err == nil {
		t.Fatal("expected trailing garbage JSON to be rejected")
	}
	reqNull := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`null`))
	if err := decodeBFFJSON(reqNull, &dst); err == nil {
		t.Fatal("expected top-level null JSON to be rejected")
	}

	prefix := `{"v":"`
	suffix := `"}`
	exactPad := strings.Repeat("a", int(maxBFFRequestBodyBytes)-len(prefix)-len(suffix))
	reqExact := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(prefix+exactPad+suffix))
	var exactDst struct {
		V string `json:"v"`
	}
	if err := decodeBFFJSON(reqExact, &exactDst); err != nil || len(exactDst.V) != len(exactPad) {
		t.Fatalf("exact-limit body failed: err=%v len=%d", err, len(exactDst.V))
	}

	overPad := strings.Repeat("a", int(maxBFFRequestBodyBytes)-len(prefix)-len(suffix)+1)
	reqOver := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(prefix+overPad+suffix))
	err := decodeBFFJSON(reqOver, &exactDst)
	var ge *GlinkError
	if !errors.As(err, &ge) || ge.Status != http.StatusRequestEntityTooLarge {
		t.Fatalf("limit+1 body got %v, want 413", err)
	}

	// 2. Outbound Client: 200 null, 200 {}, concatenated JSON, and trailing garbage -> 502.
	for _, payload := range []string{`null`, `{}`, `{"id":"t1"}{"id":"t2"}`, `{"id":"t1"} junk`} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, payload)
		}))
		c := NewClient(ClientConfig{BaseURL: srv.URL, APIKey: "k"})

		if _, err := c.CreateUpload(context.Background(), CreateUploadInput{FileName: "a.png", FileType: "image/png", FileSize: 10}); !errors.As(err, &ge) || ge.Status != http.StatusBadGateway {
			t.Errorf("CreateUpload(%s) got %v, want 502", payload, err)
		}
		if _, err := c.GetThread(context.Background(), "req_1", "a@b.com"); !errors.As(err, &ge) || ge.Status != http.StatusBadGateway {
			t.Errorf("GetThread(%s) got %v, want 502", payload, err)
		}
		if _, err := c.CreateComment(context.Background(), "req_1", CreateCommentInput{Text: "hi"}); !errors.As(err, &ge) || ge.Status != http.StatusBadGateway {
			t.Errorf("CreateComment(%s) got %v, want 502", payload, err)
		}
		srv.Close()
	}
}

type flakyMutationStore struct {
	*MemoryStore
	markReadFailsLeft atomic.Int32
	releaseFailsLeft  atomic.Int32
}

func (f *flakyMutationStore) MarkRead(ctx context.Context, ownerID, kind string, itemIDs []string, at time.Time) (int, error) {
	if f.markReadFailsLeft.Add(-1) >= 0 {
		return 0, errors.New("transient mark read error")
	}
	return f.MemoryStore.MarkRead(ctx, ownerID, kind, itemIDs, at)
}

func (f *flakyMutationStore) ReleaseUploadQuota(ctx context.Context, ownerID string, reservationID int64) error {
	if f.releaseFailsLeft.Add(-1) >= 0 {
		return errors.New("transient release quota error")
	}
	return f.MemoryStore.ReleaseUploadQuota(ctx, ownerID, reservationID)
}

func TestAstraRegressionReadStateRetryAndUploadQuotaRefundRetry(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	var createReqCalls atomic.Int32
	var createCommentCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/external/requests":
			createReqCalls.Add(1)
			_ = json.NewEncoder(w).Encode(CreatedRequest{ID: "req_new", Title: "T", Content: "C"})
		case "/api/external/requests/req_new/comments":
			createCommentCalls.Add(1)
			_ = json.NewEncoder(w).Encode(Comment{ID: "cmt_1", Text: "hello"})
		case "/api/external/uploads":
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, `{"error":"upstream upload failed"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	// 1. Transient MarkRead failure recovers on retry while upstream mutation runs once.
	store := &flakyMutationStore{MemoryStore: NewMemoryStore()}
	store.markReadFailsLeft.Store(1)
	store.releaseFailsLeft.Store(1)

	var reported []string
	svc, err := NewService(Config{
		BaseURL:          upstream.URL,
		APIKey:           "k",
		Store:            store,
		UploadQuotaBytes: 1000,
		Now:              func() time.Time { return now },
		OnError: func(op string, _ error) {
			reported = append(reported, op)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	caller := &Caller{UserID: "u1", Email: "u1@example.com", EmailVerified: true}
	if _, err := svc.CreateRequest(context.Background(), caller, SubmitRequestInput{Title: "T", Content: "C"}); err != nil {
		t.Fatalf("CreateRequest: %v", err)
	}
	if createReqCalls.Load() != 1 {
		t.Fatalf("upstream CreateRequest called %d times, want 1", createReqCalls.Load())
	}
	states, err := store.GetItemStates(context.Background(), "u1", ItemKindRequest, []string{"req_new"})
	if err != nil || states["req_new"].ReadAt == nil {
		t.Fatalf("MarkRead retry did not recover read state: %+v %v", states, err)
	}

	// 2. Persistent MarkRead failure reports via OnError without failing CreateComment.
	store.markReadFailsLeft.Store(10)
	if _, err := svc.CreateComment(context.Background(), caller, "req_new", PostCommentInput{Text: "hi"}); err != nil {
		t.Fatalf("CreateComment: %v", err)
	}
	if createCommentCalls.Load() != 1 || !slices.Contains(reported, "mark_request_read") {
		t.Fatalf("expected 1 comment call + OnError mark_request_read, got calls=%d ops=%v", createCommentCalls.Load(), reported)
	}

	// 3. Failed upload with transient ReleaseUploadQuota failure recovers quota on retry.
	if _, err := svc.CreateUpload(context.Background(), caller, RequestUploadInput{
		FileName: "shot.png", FileType: "image/png", FileSize: 900,
	}); err == nil {
		t.Fatal("expected upload error from upstream 502")
	}
	// Full 1000-byte quota should be available again after the retried refund!
	allowed, used, _, err := store.ReserveUploadQuota(context.Background(), "u1", 900, 1000, DefaultUploadQuotaWindow, now)
	if err != nil || !allowed || used != 900 {
		t.Fatalf("quota was not restored by retried refund: allowed=%v used=%d err=%v", allowed, used, err)
	}
}

func TestAstraRegressionMemoryStoreCleanupAndClockPropagation(t *testing.T) {
	t.Parallel()

	// 1. Default MemoryStore uses Service's injected historical clock.
	var (
		clockMu sync.Mutex
		now     = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	)
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	svc, err := NewService(Config{
		APIKey: "k",
		Now:    clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	mem := svc.Store().(*MemoryStore)

	ctx := context.Background()
	if err := mem.UpsertEmailProof(ctx, EmailProofRecord{
		OwnerID:   "u1",
		Email:     "u1@example.com",
		ProofEnc:  "enc",
		ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	// Still valid relative to injected 2020 clock even though 2020 is in the past vs wall clock!
	if rec, err := mem.GetEmailProof(ctx, "u1"); err != nil || rec == nil {
		t.Fatalf("default MemoryStore ignored Service injected clock: (%+v, %v)", rec, err)
	}

	// Create desktop session + desktop OAuth state expiring in 1h.
	if err := mem.CreateDesktopSession(ctx, DesktopSession{
		ID:        "sess_1",
		TokenHash: "tok_hash_1",
		OwnerID:   "u1",
		Email:     "u1@example.com",
		ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := mem.CreateDesktopOAuthState(ctx, DesktopOAuthState{
		StateHash:       "st_hash_1",
		PollTokenHash:   "poll_hash_1",
		OwnerID:         "u1",
		CodeVerifierEnc: "enc_v",
		RedirectURI:     "https://app.example.com/callback",
		ExpiresAt:       now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	advance(2 * time.Hour)
	if rec, err := mem.GetEmailProof(ctx, "u1"); err != nil || rec != nil {
		t.Fatalf("expected expired email proof after clock advance, got (%+v, %v)", rec, err)
	}

	removed := mem.PruneExpired(clock())
	if removed != 3 {
		t.Fatalf("PruneExpired removed %d records, want 3", removed)
	}
	if len(mem.emailProofs) != 0 || len(mem.desktopSessions) != 0 || len(mem.desktopOAuthStates) != 0 || len(mem.desktopOAuthByPoll) != 0 {
		t.Fatalf("expired records remained in MemoryStore maps: proofs=%d sessions=%d oauth=%d poll=%d",
			len(mem.emailProofs), len(mem.desktopSessions), len(mem.desktopOAuthStates), len(mem.desktopOAuthByPoll))
	}
}

func TestAstraRegressionInjectedClientEnabledAndUpstreamErrorTranslation(t *testing.T) {
	t.Parallel()

	// 1. Enabled() derives exclusively from effective client.
	cases := []struct {
		name string
		cfg  Config
		want bool
	}{
		{"default empty", Config{}, false},
		{"default keyed", Config{APIKey: "k"}, true},
		{"injected unkeyed overrides cfg.APIKey", Config{APIKey: "k", Client: NewClient(ClientConfig{})}, false},
		{"injected keyed with empty cfg.APIKey", Config{Client: NewClient(ClientConfig{APIKey: "k"})}, true},
	}
	for _, tc := range cases {
		svc, err := NewService(tc.cfg)
		if err != nil {
			t.Fatalf("%s: NewService: %v", tc.name, err)
		}
		if svc.Enabled() != tc.want {
			t.Errorf("%s: Enabled() = %v, want %v", tc.name, svc.Enabled(), tc.want)
		}
	}

	// Conflicting config returns clean disabled status instead of 503.
	disabledSvc, _ := NewService(Config{APIKey: "k", Client: NewClient(ClientConfig{})})
	st, err := disabledSvc.GetStatus(context.Background(), &Caller{UserID: "u1", Email: "u1@example.com"})
	if err != nil || st.Enabled {
		t.Fatalf("conflicting client GetStatus = (%+v, %v), want enabled=false", st, err)
	}

	// 2. Upstream timeout -> 504, disconnect -> 502, malformed JSON -> 502, caller cancel -> context.Canceled.
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(500 * time.Millisecond):
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer slowSrv.Close()

	timeoutSvc, _ := NewService(Config{
		BaseURL: slowSrv.URL,
		APIKey:  "k",
		HTTPClient: &http.Client{
			Timeout: 40 * time.Millisecond,
		},
		ResolveIdentity: func(*http.Request) (*Caller, error) {
			return &Caller{UserID: "u1", Email: "u1@example.com", EmailVerified: true}, nil
		},
	})
	rec := httptest.NewRecorder()
	timeoutSvc.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/glink/status", nil))
	if rec.Code != http.StatusGatewayTimeout {
		t.Fatalf("upstream timeout status = %d, want 504 (%s)", rec.Code, rec.Body.String())
	}

	// Disconnected server -> 502.
	deadSrv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	deadURL := deadSrv.URL
	deadSrv.Close()
	deadSvc, _ := NewService(Config{
		BaseURL: deadURL,
		APIKey:  "k",
		ResolveIdentity: func(*http.Request) (*Caller, error) {
			return &Caller{UserID: "u1", Email: "u1@example.com", EmailVerified: true}, nil
		},
	})
	rec = httptest.NewRecorder()
	deadSvc.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/glink/status", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("upstream disconnect status = %d, want 502 (%s)", rec.Code, rec.Body.String())
	}

	// Malformed JSON -> 502.
	badJSONSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{not valid json`)
	}))
	defer badJSONSrv.Close()
	badJSONSvc, _ := NewService(Config{
		BaseURL: badJSONSrv.URL,
		APIKey:  "k",
		ResolveIdentity: func(*http.Request) (*Caller, error) {
			return &Caller{UserID: "u1", Email: "u1@example.com", EmailVerified: true}, nil
		},
	})
	rec = httptest.NewRecorder()
	badJSONSvc.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/glink/status", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("malformed upstream JSON status = %d, want 502 (%s)", rec.Code, rec.Body.String())
	}

	// Caller cancellation preserves context.Canceled.
	c := NewClient(ClientConfig{BaseURL: slowSrv.URL, APIKey: "k"})
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = c.GetThread(cancelCtx, "req_1", "a@b.com")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("caller cancel got %v, want context.Canceled", err)
	}
}

func TestAstraRegressionRootMountEmbedEscapingWriteJSONCommentRunesQuotaWindow(t *testing.T) {
	t.Parallel()

	// 1. Root mount `/` produces clean single-slash paths in single and multi-project modes.
	for _, tc := range []struct {
		basePath     string
		wantCallback string
		wantCookie   string
	}{
		{"/", "https://app.example.com/account/callback", "/account"},
		{"/api/glink", "https://app.example.com/api/glink/account/callback", "/api/glink/account"},
		{"/api/glink/", "https://app.example.com/api/glink/account/callback", "/api/glink/account"},
	} {
		svc, err := NewService(Config{
			APIKey:           "k",
			ProjectID:        "proj_1",
			EncryptionSecret: "super-secret-encryption-key-for-tests-32b",
			PublicBaseURL:    "https://app.example.com",
			BasePath:         tc.basePath,
			ResolveIdentity: func(*http.Request) (*Caller, error) {
				return &Caller{UserID: "u1", Email: "u1@example.com", EmailVerified: true}, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, joinRoutePath(normalizeRoutePath(tc.basePath, DefaultBasePath), "/account/connect"), nil)
		if got := svc.callbackURL(req); got != tc.wantCallback {
			t.Errorf("basePath %q callbackURL = %q, want %q", tc.basePath, got, tc.wantCallback)
		}
		rec := httptest.NewRecorder()
		svc.ServeHTTP(rec, req)
		if rec.Code != http.StatusFound {
			t.Fatalf("basePath %q connect status = %d", tc.basePath, rec.Code)
		}
		cookies := rec.Result().Cookies()
		if len(cookies) == 0 || cookies[0].Path != tc.wantCookie {
			t.Errorf("basePath %q cookie path = %+v, want %q", tc.basePath, cookies, tc.wantCookie)
		}
	}

	// Root-mounted MultiHandler (`/`).
	multiSvc, _ := NewService(Config{
		APIKey:           "k",
		ProjectID:        "proj_1",
		EncryptionSecret: "super-secret-encryption-key-for-tests-32b",
		PublicBaseURL:    "https://app.example.com",
		ResolveIdentity: func(*http.Request) (*Caller, error) {
			return &Caller{UserID: "u1", Email: "u1@example.com", EmailVerified: true}, nil
		},
	})
	mh := NewMultiHandler("/", func(_ context.Context, user, slug string) (*Service, error) {
		if user == "kitze" && slug == "sotto" {
			return multiSvc, nil
		}
		return nil, nil
	})
	rec := httptest.NewRecorder()
	mh.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/kitze/sotto/account/connect", nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("root multi connect status = %d %s", rec.Code, rec.Body.String())
	}
	loc, _ := url.Parse(rec.Header().Get("Location"))
	if got := loc.Query().Get("redirect_uri"); got != "https://app.example.com/kitze/sotto/account/callback" {
		t.Fatalf("root multi redirect_uri = %q", got)
	}

	// 2. Embed URL escapes literal percent characters, spaces, Unicode, and semver cleanly.
	for _, ver := range []string{"100%20beta", "50%", "v1.2.3+build", "hello world", "v2.0-日本語"} {
		rawURL, err := BuildEmbedURL("https://glink.so", "kitze", "sotto", EmbedOptions{
			Kind:    EmbedKindVersionSummary,
			Version: ver,
		})
		if err != nil {
			t.Fatalf("BuildEmbedURL(%q): %v", ver, err)
		}
		parsed, err := url.Parse(rawURL)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", rawURL, err)
		}
		// Decoded path segments must preserve the exact literal version string.
		wantPath := "/kitze/sotto/changelog/v/" + ver + "/summary"
		if parsed.Path != wantPath {
			t.Errorf("version %q decoded path = %q, want %q (raw=%q)", ver, parsed.Path, wantPath, rawURL)
		}
		if strings.Contains(ver, "%") && !strings.Contains(parsed.EscapedPath(), "%25") {
			t.Errorf("version %q escaped path %q did not escape literal %%", ver, parsed.EscapedPath())
		}
	}

	// 3. writeBFFJSON marshals before committing HTTP status.
	var hookOp string
	rec = httptest.NewRecorder()
	writeBFFJSONWithHook(rec, http.StatusOK, failingJSONMarshaler{}, func(op string, _ error) {
		hookOp = op
	})
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("failing marshaler status = %d, want 500", rec.Code)
	}
	if hookOp != "encode_response" {
		t.Fatalf("hookOp = %q, want encode_response", hookOp)
	}
	var errPayload map[string]string
	if err := json.Unmarshal(bytes.TrimSpace(rec.Body.Bytes()), &errPayload); err != nil || errPayload["code"] != "INTERNAL_SERVER_ERROR" {
		t.Fatalf("failing marshaler body = %q (err=%v)", rec.Body.String(), err)
	}

	// 4. prepareStoreItemIDs returns sorted IDs without mutating caller slice.
	orig := []string{"item_z", "item_a", "item_m", "item_a"}
	origCopy := slices.Clone(orig)
	sorted, err := prepareStoreItemIDs(orig)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sorted, []string{"item_a", "item_m", "item_z"}) {
		t.Fatalf("prepareStoreItemIDs = %v, want sorted deduped", sorted)
	}
	if !slices.Equal(orig, origCopy) {
		t.Fatalf("prepareStoreItemIDs mutated caller slice: %v", orig)
	}

	// 5. Comment length counts UTF-8 runes, not bytes.
	commentSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(Comment{ID: "cmt_ok", Text: "ok"})
	}))
	defer commentSrv.Close()
	cmtSvc, _ := NewService(Config{BaseURL: commentSrv.URL, APIKey: "k"})
	caller := &Caller{UserID: "u1", Email: "u1@example.com", EmailVerified: true}

	// 20,000 three-byte CJK chars = 60,000 bytes, 20,000 runes -> must succeed!
	if _, err := cmtSvc.CreateComment(context.Background(), caller, "req_1", PostCommentInput{
		Text: strings.Repeat("漢", 20000),
	}); err != nil {
		t.Fatalf("20,000 CJK runes rejected: %v", err)
	}
	// 50,000 four-byte emoji runes -> must succeed!
	if _, err := cmtSvc.CreateComment(context.Background(), caller, "req_1", PostCommentInput{
		Text: strings.Repeat("🚀", 50000),
	}); err != nil {
		t.Fatalf("50,000 emoji runes rejected: %v", err)
	}
	// 50,001 accented runes -> must fail with TEXT_TOO_LONG!
	var ge *GlinkError
	if _, err := cmtSvc.CreateComment(context.Background(), caller, "req_1", PostCommentInput{
		Text: strings.Repeat("é", 50001),
	}); !errors.As(err, &ge) || ge.Code != "TEXT_TOO_LONG" {
		t.Fatalf("50,001 runes got %v, want TEXT_TOO_LONG", err)
	}

	// 6. Upload quota error reports configured window instead of hardcoded "24-hour".
	quotaSvc, _ := NewService(Config{
		BaseURL:           commentSrv.URL,
		APIKey:            "k",
		UploadQuotaBytes:  100,
		UploadQuotaWindow: time.Hour,
	})
	_, err = quotaSvc.CreateUpload(context.Background(), caller, RequestUploadInput{
		FileName: "a.png", FileType: "image/png", FileSize: 200,
	})
	if !errors.As(err, &ge) || ge.Code != "UPLOAD_QUOTA_EXCEEDED" {
		t.Fatalf("expected UPLOAD_QUOTA_EXCEEDED, got %v", err)
	}
	if strings.Contains(ge.Message, "24-hour") {
		t.Fatalf("1-hour quota error message still says 24-hour: %q", ge.Message)
	}
}
