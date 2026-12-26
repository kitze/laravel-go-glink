package glink_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	glink "github.com/kitze/laravel-go-glink"
)

// channelUpstream simulates Glink's channel/app/mode visibility rules and
// records every upstream call so tests can assert forwarding and caching.
type channelUpstream struct {
	mu               sync.Mutex
	calls            int
	changelogQueries []string
}

var channelReleases = []struct{ id, channel, app string }{
	{"chg_default", "", "web"}, // only visible when no channel is requested
	{"chg_s1", "stable", "desktop"},
	{"chg_s2", "stable", "web"},
	{"chg_s3", "stable", "web"},
	{"chg_b1", "beta", "desktop"},
	{"chg_b2", "beta", "desktop"},
	{"chg_a1", "alpha", "web"},
}

func (u *channelUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u.mu.Lock()
	u.calls++
	if r.URL.Path == "/api/external/changelogs" {
		u.changelogQueries = append(u.changelogQueries, r.URL.Query().Encode())
	}
	u.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/api/external/categories":
		_ = json.NewEncoder(w).Encode([]glink.Category{{ID: "cat_1", Name: "Bug"}})
	case "/api/external/requests":
		activity := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
		_ = json.NewEncoder(w).Encode([]glink.RequestListItem{
			{ID: "req_1", LastOwnerActivityAt: &activity},
			{ID: "req_2", LastOwnerActivityAt: &activity},
		})
	case "/api/external/changelogs":
		rank := map[string]int{"stable": 0, "beta": 1, "alpha": 2}
		q := r.URL.Query()
		channel, app, exact := q.Get("channel"), q.Get("app"), q.Get("mode") == "exact"
		out := []glink.Changelog{}
		for _, rel := range channelReleases {
			var visible bool
			switch {
			case channel == "":
				visible = rel.channel == "" || rel.channel == "stable"
			case exact:
				visible = rel.channel == channel
			default:
				visible = rel.channel != "" && rank[rel.channel] <= rank[channel]
			}
			if visible && (app == "" || app == rel.app) {
				out = append(out, glink.Changelog{ID: rel.id})
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	default:
		http.NotFound(w, r)
	}
}

func (u *channelUpstream) snapshot() (int, []string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.calls, append([]string(nil), u.changelogQueries...)
}

func newChannelService(t *testing.T) (*glink.Service, *channelUpstream, *glink.Caller) {
	t.Helper()
	up := &channelUpstream{}
	srv := httptest.NewServer(up)
	t.Cleanup(srv.Close)
	caller := &glink.Caller{UserID: "usr_1", Email: "u@example.com", EmailVerified: true}
	svc, err := glink.NewService(glink.Config{
		BaseURL: srv.URL,
		APIKey:  "test_key",
		ResolveIdentity: func(*http.Request) (*glink.Caller, error) {
			c := *caller
			return &c, nil
		},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc, up, caller
}

func getBFF(svc *glink.Service, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/glink"+path, nil))
	return rec
}

func getBFFInto(t *testing.T, svc *glink.Service, path string, out any) {
	t.Helper()
	rec := getBFF(svc, path)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s: %d %s", path, rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
		t.Fatalf("GET %s: decode: %v", path, err)
	}
}

// Counts assume chg_b1 is read and chg_s1 is seen but still unread.
var statusFilterCases = []struct {
	name, query, upstream string
	unread, unseen        int
}{
	{"omitted default", "", "limit=100", 4, 3},
	{"stable", "channel=stable", "channel=stable&limit=100", 3, 2},
	{"beta", "channel=beta", "channel=beta&limit=100", 4, 3},
	{"alpha", "channel=alpha", "channel=alpha&limit=100", 5, 4},
	{"stable exact", "channel=stable&mode=exact", "channel=stable&limit=100&mode=exact", 3, 2},
	{"beta exact", "channel=beta&mode=exact", "channel=beta&limit=100&mode=exact", 1, 1},
	{"beta cumulative", "channel=beta&mode=cumulative", "channel=beta&limit=100&mode=cumulative", 4, 3},
	{"alpha exact via alias", "channel=alpha&visibilityMode=exact", "channel=alpha&limit=100&mode=exact", 1, 1},
	{"alpha cumulative via alias", "channel=alpha&visibilityMode=cumulative", "channel=alpha&limit=100&mode=cumulative", 5, 4},
	{"app only", "app=desktop", "app=desktop&limit=100", 1, 0},
	{"beta desktop", "channel=beta&app=desktop", "app=desktop&channel=beta&limit=100", 2, 1},
	{"beta web", "channel=beta&app=web", "app=web&channel=beta&limit=100", 2, 2},
	{"beta desktop exact", "channel=beta&app=desktop&mode=exact", "app=desktop&channel=beta&limit=100&mode=exact", 1, 1},
}

func seedReadState(t *testing.T, svc *glink.Service, caller *glink.Caller) {
	t.Helper()
	ctx := context.Background()
	if _, err := svc.MarkChangelogsRead(ctx, caller, []string{"chg_b1"}); err != nil {
		t.Fatalf("MarkChangelogsRead: %v", err)
	}
	if _, err := svc.MarkChangelogsSeen(ctx, caller, []string{"chg_s1"}); err != nil {
		t.Fatalf("MarkChangelogsSeen: %v", err)
	}
	if err := svc.MarkRequestRead(ctx, caller, "req_2"); err != nil {
		t.Fatalf("MarkRequestRead: %v", err)
	}
}

func TestStatusFiltersAndBadgeParity(t *testing.T) {
	for _, tc := range statusFilterCases {
		t.Run(tc.name, func(t *testing.T) {
			svc, up, caller := newChannelService(t)
			seedReadState(t, svc, caller)

			var st glink.StatusResponse
			getBFFInto(t, svc, "/status?"+tc.query, &st)
			if st.UnreadChangelogs != tc.unread || st.UnseenChangelogs != tc.unseen {
				t.Fatalf("status unread/unseen = %d/%d, want %d/%d", st.UnreadChangelogs, st.UnseenChangelogs, tc.unread, tc.unseen)
			}
			if st.UnreadRequests != 1 || st.TotalUnread != tc.unread+1 {
				t.Fatalf("request/total unread = %d/%d, want 1/%d", st.UnreadRequests, st.TotalUnread, tc.unread+1)
			}
			if _, queries := up.snapshot(); !reflect.DeepEqual(queries, []string{tc.upstream}) {
				t.Fatalf("upstream queries = %v, want [%s]", queries, tc.upstream)
			}

			var ch glink.ChangelogsResponse
			getBFFInto(t, svc, "/changelogs?"+tc.query, &ch)
			if ch.UnreadCount != st.UnreadChangelogs || ch.UnseenCount != st.UnseenChangelogs {
				t.Fatalf("badge mismatch: changelogs %d/%d, status %d/%d", ch.UnreadCount, ch.UnseenCount, st.UnreadChangelogs, st.UnseenChangelogs)
			}
		})
	}
}

func TestStatusRejectsInvalidFilters(t *testing.T) {
	cases := []struct {
		query, code string
		filter      glink.ChangelogFilter
	}{
		{"channel=../evil", "INVALID_CHANNEL", glink.ChangelogFilter{Channel: "../evil"}},
		{"channel=..", "INVALID_CHANNEL", glink.ChangelogFilter{Channel: ".."}},
		{"channel=bad%20space", "INVALID_CHANNEL", glink.ChangelogFilter{Channel: "bad space"}},
		{"channel=" + strings.Repeat("a", 65), "INVALID_CHANNEL", glink.ChangelogFilter{Channel: strings.Repeat("a", 65)}},
		{"app=bad/app", "INVALID_APP", glink.ChangelogFilter{App: "bad/app"}},
		{"mode=bogus", "INVALID_VISIBILITY_MODE", glink.ChangelogFilter{Mode: "bogus"}},
		{"visibilityMode=bogus", "INVALID_VISIBILITY_MODE", glink.ChangelogFilter{Mode: "bogus"}},
	}
	svc, up, caller := newChannelService(t)
	for _, tc := range cases {
		for _, endpoint := range []string{"/status?", "/changelogs?"} {
			rec := getBFF(svc, endpoint+tc.query)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.code) {
				t.Errorf("GET %s%s: %d %s, want 400 %s", endpoint, tc.query, rec.Code, rec.Body.String(), tc.code)
			}
		}
		var ge *glink.GlinkError
		if _, err := svc.GetStatusWithOptions(context.Background(), caller, tc.filter); !errors.As(err, &ge) || ge.Code != tc.code {
			t.Errorf("GetStatusWithOptions(%+v) error = %v, want %s", tc.filter, err, tc.code)
		}
	}
	if calls, _ := up.snapshot(); calls != 0 {
		t.Fatalf("invalid filters reached upstream %d times", calls)
	}
}

func TestStatusFilterCacheIsolation(t *testing.T) {
	// Sequential: each distinct filter is fetched once, then served from its own
	// entry, which /changelogs shares.
	svc, up, caller := newChannelService(t)
	seedReadState(t, svc, caller)
	want := map[string]bool{}
	for round := 0; round < 2; round++ {
		for _, tc := range statusFilterCases {
			want[tc.upstream] = true
			var st glink.StatusResponse
			getBFFInto(t, svc, "/status?"+tc.query, &st)
			var ch glink.ChangelogsResponse
			getBFFInto(t, svc, "/changelogs?"+tc.query, &ch)
			if st.UnreadChangelogs != tc.unread || ch.UnreadCount != tc.unread {
				t.Fatalf("round %d %s: status/changelogs unread = %d/%d, want %d", round, tc.name, st.UnreadChangelogs, ch.UnreadCount, tc.unread)
			}
		}
	}
	_, queries := up.snapshot()
	got := map[string]bool{}
	for _, q := range queries {
		got[q] = true
	}
	if len(queries) != len(want) || !reflect.DeepEqual(got, want) {
		t.Fatalf("upstream queries = %v, want one fetch for each of %d filters", queries, len(want))
	}

	// Concurrent: a cold cache under contention must never cross filters.
	svc, _, caller = newChannelService(t)
	seedReadState(t, svc, caller)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		for _, tc := range statusFilterCases {
			wg.Add(1)
			go func() {
				defer wg.Done()
				q, _ := url.ParseQuery(tc.upstream)
				st, err := svc.GetStatusWithOptions(context.Background(), caller, glink.ChangelogFilter{
					Channel: q.Get("channel"), App: q.Get("app"), Mode: q.Get("mode"),
				})
				if err != nil {
					t.Errorf("%s: %v", tc.name, err)
					return
				}
				if st.UnreadChangelogs != tc.unread || st.UnseenChangelogs != tc.unseen || st.UnreadRequests != 1 {
					t.Errorf("%s: got %+v, want unread=%d unseen=%d requests=1", tc.name, st, tc.unread, tc.unseen)
				}
			}()
		}
	}
	wg.Wait()
}

func TestGetStatusBackwardCompatible(t *testing.T) {
	ctx := context.Background()
	svc, up, caller := newChannelService(t)
	seedReadState(t, svc, caller)

	base, err := svc.GetStatus(ctx, caller)
	if err != nil {
		t.Fatalf("GetStatus: %v", err)
	}
	if _, queries := up.snapshot(); !reflect.DeepEqual(queries, []string{"limit=100"}) {
		t.Fatalf("GetStatus upstream queries = %v, want [limit=100]", queries)
	}
	if !base.Enabled || base.UnreadChangelogs != 4 || base.UnseenChangelogs != 3 || base.UnreadRequests != 1 || base.TotalUnread != 5 {
		t.Fatalf("GetStatus = %+v", base)
	}

	// A caller-supplied limit never narrows the badge window.
	limited, err := svc.GetStatusWithOptions(ctx, caller, glink.ChangelogFilter{Limit: 1})
	if err != nil || !reflect.DeepEqual(base, limited) {
		t.Fatalf("GetStatusWithOptions(Limit: 1) = (%+v, %v), want %+v", limited, err, base)
	}
	for _, path := range []string{"/status", "/status?limit=1", "/status?limit=junk", "/status?channel=&app=&mode="} {
		var st glink.StatusResponse
		getBFFInto(t, svc, path, &st)
		if !reflect.DeepEqual(*base, st) {
			t.Fatalf("GET %s = %+v, want %+v", path, st, *base)
		}
	}
	if _, queries := up.snapshot(); len(queries) != 1 {
		t.Fatalf("default status calls did not share one cache entry: %v", queries)
	}

	// Filtered calls are read-only: the default view is unchanged afterwards.
	if _, err := svc.GetStatusWithOptions(ctx, caller, glink.ChangelogFilter{Channel: "alpha", Mode: "exact"}); err != nil {
		t.Fatalf("GetStatusWithOptions: %v", err)
	}
	after, err := svc.GetStatus(ctx, caller)
	if err != nil || !reflect.DeepEqual(base, after) {
		t.Fatalf("GetStatus after filtered call = (%+v, %v), want %+v", after, err, base)
	}

	disabled, err := glink.NewService(glink.Config{})
	if err != nil {
		t.Fatalf("NewService disabled: %v", err)
	}
	st, err := disabled.GetStatusWithOptions(ctx, caller, glink.ChangelogFilter{Channel: "beta"})
	if err != nil || st.Enabled {
		t.Fatalf("disabled GetStatusWithOptions = (%+v, %v), want enabled=false", st, err)
	}
}
