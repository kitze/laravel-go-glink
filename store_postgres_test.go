package glink_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	glink "github.com/kitze/laravel-go-glink"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func TestPostgresStoreNilDB(t *testing.T) {
	if _, err := glink.NewPostgresStore(nil); err == nil {
		t.Fatal("expected error for nil *sql.DB")
	}
}

func TestPostgresStoreIntegration(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("GLINK_TEST_POSTGRES_DSN"))
	if dsn == "" {
		t.Skip("GLINK_TEST_POSTGRES_DSN not set; skipping live Postgres integration test")
	}

	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("db.PingContext: %v", err)
	}

	store, err := glink.NewPostgresStore(db)
	if err != nil {
		t.Fatalf("NewPostgresStore: %v", err)
	}

	// AutoMigrate must be idempotent.
	if err := store.AutoMigrate(ctx); err != nil {
		t.Fatalf("AutoMigrate #1: %v", err)
	}
	if err := store.AutoMigrate(ctx); err != nil {
		t.Fatalf("AutoMigrate #2: %v", err)
	}

	// Clean slate for test tables.
	for _, tbl := range []string{
		"glink_item_states",
		"glink_account_links",
		"glink_email_proofs",
		"glink_upload_quotas",
		"glink_desktop_sessions",
		"glink_desktop_oauth_states",
	} {
		if _, err := db.ExecContext(ctx, "TRUNCATE TABLE "+tbl); err != nil {
			t.Fatalf("truncate %s: %v", tbl, err)
		}
	}

	t0 := time.Now().UTC().Truncate(time.Second)

	// 0. H3: Empty ownerID rejected by Go methods AND Postgres CHECK constraints; M2: >500 items rejected.
	if _, err := store.GetItemStates(ctx, "", glink.ItemKindChangelog, []string{"chg_1"}); !errors.Is(err, glink.ErrInvalidOwnerID) {
		t.Fatalf("expected ErrInvalidOwnerID on GetItemStates, got %v", err)
	}
	if _, err := store.MarkSeen(ctx, "   ", glink.ItemKindChangelog, []string{"chg_1"}, t0); !errors.Is(err, glink.ErrInvalidOwnerID) {
		t.Fatalf("expected ErrInvalidOwnerID on MarkSeen, got %v", err)
	}
	if err := store.UpsertAccountLink(ctx, glink.AccountLink{OwnerID: ""}); !errors.Is(err, glink.ErrInvalidOwnerID) {
		t.Fatalf("expected ErrInvalidOwnerID on UpsertAccountLink, got %v", err)
	}
	if err := store.UpsertEmailProof(ctx, glink.EmailProofRecord{OwnerID: ""}); !errors.Is(err, glink.ErrInvalidOwnerID) {
		t.Fatalf("expected ErrInvalidOwnerID on UpsertEmailProof, got %v", err)
	}
	if _, _, _, err := store.ReserveUploadQuota(ctx, "", 10, 100, time.Hour, t0); !errors.Is(err, glink.ErrInvalidOwnerID) {
		t.Fatalf("expected ErrInvalidOwnerID on ReserveUploadQuota, got %v", err)
	}
	if err := store.ReleaseUploadQuota(ctx, "", 1); !errors.Is(err, glink.ErrInvalidOwnerID) {
		t.Fatalf("expected ErrInvalidOwnerID on ReleaseUploadQuota, got %v", err)
	}
	// Verify DB-level CHECK constraint rejects empty owner_id directly.
	if _, err := db.ExecContext(ctx, `INSERT INTO glink_item_states (owner_id, kind, item_id) VALUES ('', 'changelog', 'x')`); err == nil {
		t.Fatal("expected Postgres CHECK constraint to reject empty owner_id")
	}

	tooMany := make([]string, 501)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("item_%d", i)
	}
	if _, err := store.GetItemStates(ctx, "owner_1", glink.ItemKindChangelog, tooMany); !errors.Is(err, glink.ErrTooManyItems) {
		t.Fatalf("expected ErrTooManyItems on GetItemStates, got %v", err)
	}
	if _, err := store.MarkSeen(ctx, "owner_1", glink.ItemKindChangelog, tooMany, t0); !errors.Is(err, glink.ErrTooManyItems) {
		t.Fatalf("expected ErrTooManyItems on MarkSeen, got %v", err)
	}

	// 1. Seen vs manual Read vs Unread transitions, preserving original first-seen timestamp (M3).
	n, err := store.MarkSeen(ctx, "owner_1", glink.ItemKindChangelog, []string{"chg_1", "chg_2"}, t0)
	if err != nil || n != 2 {
		t.Fatalf("MarkSeen = %d, %v", n, err)
	}
	states, err := store.GetItemStates(ctx, "owner_1", glink.ItemKindChangelog, []string{"chg_1", "chg_2", "chg_missing"})
	if err != nil || len(states) != 2 {
		t.Fatalf("GetItemStates after seen: %+v, err=%v", states, err)
	}
	if states["chg_1"].SeenAt == nil || !states["chg_1"].SeenAt.Equal(t0) || states["chg_1"].ReadAt != nil {
		t.Fatalf("MarkSeen must set seen_at=t0 and leave read_at nil: %+v", states["chg_1"])
	}

	t1 := t0.Add(time.Minute)
	if n, err := store.MarkRead(ctx, "owner_1", glink.ItemKindChangelog, []string{"chg_1"}, t1); err != nil || n != 1 {
		t.Fatalf("MarkRead = %d, %v", n, err)
	}
	states, _ = store.GetItemStates(ctx, "owner_1", glink.ItemKindChangelog, []string{"chg_1", "chg_2"})
	if states["chg_1"].ReadAt == nil || !states["chg_1"].ReadAt.Equal(t1) || !states["chg_1"].SeenAt.Equal(t0) || states["chg_2"].ReadAt != nil {
		t.Fatalf("MarkRead must advance read_at=t1 and preserve seen_at=t0: %+v", states)
	}

	// Marking seen again must preserve BOTH read_at AND original first seen_at!
	t2 := t1.Add(time.Minute)
	if _, err := store.MarkSeen(ctx, "owner_1", glink.ItemKindChangelog, []string{"chg_1"}, t2); err != nil {
		t.Fatalf("MarkSeen re-touch: %v", err)
	}
	states, _ = store.GetItemStates(ctx, "owner_1", glink.ItemKindChangelog, []string{"chg_1"})
	if states["chg_1"].ReadAt == nil || !states["chg_1"].ReadAt.Equal(t1) || !states["chg_1"].SeenAt.Equal(t0) {
		t.Fatalf("MarkSeen must preserve read_at=t1 and first seen_at=t0: %+v", states["chg_1"])
	}

	// MarkUnread clears read_at while preserving original seen_at.
	t3 := t2.Add(time.Minute)
	if n, err := store.MarkUnread(ctx, "owner_1", glink.ItemKindChangelog, []string{"chg_1", "chg_2"}, t3); err != nil || n != 1 {
		t.Fatalf("MarkUnread = %d, %v", n, err)
	}
	states, _ = store.GetItemStates(ctx, "owner_1", glink.ItemKindChangelog, []string{"chg_1"})
	if states["chg_1"].ReadAt != nil || states["chg_1"].SeenAt == nil || !states["chg_1"].SeenAt.Equal(t0) {
		t.Fatalf("MarkUnread must clear read_at and preserve seen_at=t0: %+v", states["chg_1"])
	}

	// 2. AccountLink owner-bound encrypted upsert + update + delete roundtrip.
	cryptoHelper, err := glink.NewCrypto("pg-test-encryption-secret-32-bytes")
	if err != nil {
		t.Fatalf("NewCrypto: %v", err)
	}
	accEnc, err := cryptoHelper.EncryptOAuthToken("owner_1", "pg_access_1")
	if err != nil {
		t.Fatalf("EncryptOAuthToken: %v", err)
	}
	refEnc, err := cryptoHelper.EncryptOAuthToken("owner_1", "pg_refresh_1")
	if err != nil {
		t.Fatalf("EncryptOAuthToken refresh: %v", err)
	}

	if err := store.UpsertAccountLink(ctx, glink.AccountLink{
		OwnerID:         "owner_1",
		GlinkUserID:     "gu_1",
		GlinkUsername:   "kitze",
		GlinkName:       "Kitze",
		GlinkEmail:      "kitze@glink.so",
		GlinkAvatarURL:  "https://glink.so/a.png",
		AccessTokenEnc:  accEnc,
		RefreshTokenEnc: refEnc,
		TokenExpiresAt:  t0.Add(time.Hour),
		LinkedAt:        t0,
		UpdatedAt:       t0,
	}); err != nil {
		t.Fatalf("UpsertAccountLink: %v", err)
	}

	gotLink, err := store.GetAccountLink(ctx, "owner_1")
	if err != nil || gotLink == nil || gotLink.GlinkUsername != "kitze" {
		t.Fatalf("GetAccountLink = %+v, %v", gotLink, err)
	}
	decAcc, err := cryptoHelper.DecryptOAuthToken("owner_1", gotLink.AccessTokenEnc)
	if err != nil || decAcc != "pg_access_1" {
		t.Fatalf("DecryptOAuthToken = %q, %v", decAcc, err)
	}
	// Swapped ownerID must fail decryption!
	if _, err := cryptoHelper.DecryptOAuthToken("owner_2", gotLink.AccessTokenEnc); !errors.Is(err, glink.ErrInvalidCiphertext) {
		t.Fatalf("expected cross-owner decrypt to fail, got %v", err)
	}

	if err := store.DeleteAccountLink(ctx, "owner_1"); err != nil {
		t.Fatalf("DeleteAccountLink: %v", err)
	}
	if gotLink, err := store.GetAccountLink(ctx, "owner_1"); err != nil || gotLink != nil {
		t.Fatalf("expected nil after delete, got %+v, %v", gotLink, err)
	}

	// 3. EmailProof upsert + get + expiry filter (M10) + delete.
	proofEnc, err := cryptoHelper.EncryptEmailProof("owner_1", "pg_proof_token")
	if err != nil {
		t.Fatalf("EncryptEmailProof: %v", err)
	}
	if err := store.UpsertEmailProof(ctx, glink.EmailProofRecord{
		OwnerID:   "owner_1",
		Email:     "u@example.com",
		ProofEnc:  proofEnc,
		ExpiresAt: t0.Add(24 * time.Hour),
		UpdatedAt: t0,
	}); err != nil {
		t.Fatalf("UpsertEmailProof: %v", err)
	}
	gotProof, err := store.GetEmailProof(ctx, "owner_1")
	if err != nil || gotProof == nil || gotProof.Email != "u@example.com" {
		t.Fatalf("GetEmailProof = %+v, %v", gotProof, err)
	}
	if decProof, err := cryptoHelper.DecryptEmailProof("owner_1", gotProof.ProofEnc); err != nil || decProof != "pg_proof_token" {
		t.Fatalf("DecryptEmailProof = %q, %v", decProof, err)
	}
	// Expired email proof must NOT be returned by GetEmailProof!
	if err := store.UpsertEmailProof(ctx, glink.EmailProofRecord{
		OwnerID:   "owner_expired",
		Email:     "old@example.com",
		ProofEnc:  proofEnc,
		ExpiresAt: t0.Add(-time.Minute),
		UpdatedAt: t0,
	}); err != nil {
		t.Fatalf("UpsertEmailProof expired: %v", err)
	}
	if expiredProof, err := store.GetEmailProof(ctx, "owner_expired"); err != nil || expiredProof != nil {
		t.Fatalf("expected nil for expired email proof, got %+v, err=%v", expiredProof, err)
	}
	if err := store.DeleteEmailProof(ctx, "owner_1"); err != nil {
		t.Fatalf("DeleteEmailProof: %v", err)
	}

	// 4. Rolling 24h upload quota with concurrent advisory-lock race safety + ReleaseUploadQuota rollback!
	const (
		quotaLimit int64 = 1000
		chunkBytes int64 = 300
	)
	var (
		wg        sync.WaitGroup
		succeeded atomic.Int32
		rejected  atomic.Int32
	)
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, _, _, err := store.ReserveUploadQuota(ctx, "owner_quota", chunkBytes, quotaLimit, 24*time.Hour, t0)
			if err != nil {
				t.Errorf("ReserveUploadQuota err: %v", err)
				return
			}
			if ok {
				succeeded.Add(1)
			} else {
				rejected.Add(1)
			}
		}()
	}
	wg.Wait()
	if succeeded.Load() != 3 || rejected.Load() != 3 {
		t.Fatalf("expected exactly 3 allowed (900/1000) and 3 rejected under advisory lock, got ok=%d rej=%d", succeeded.Load(), rejected.Load())
	}

	// Advancing >24h prunes expired quota rows and allows uploading again; test ReleaseUploadQuota refund.
	ok, used, resID, err := store.ReserveUploadQuota(ctx, "owner_quota", 900, quotaLimit, 24*time.Hour, t0.Add(25*time.Hour))
	if err != nil || !ok || used != 900 || resID <= 0 {
		t.Fatalf("expected quota reset after 24h window, got ok=%v used=%d resID=%d err=%v", ok, used, resID, err)
	}
	if err := store.ReleaseUploadQuota(ctx, "owner_quota", resID); err != nil {
		t.Fatalf("ReleaseUploadQuota: %v", err)
	}
	// After release, full 1000 bytes are available again!
	ok, used, _, err = store.ReserveUploadQuota(ctx, "owner_quota", 1000, quotaLimit, 24*time.Hour, t0.Add(25*time.Hour))
	if err != nil || !ok || used != 1000 {
		t.Fatalf("expected full quota after ReleaseUploadQuota, got ok=%v used=%d err=%v", ok, used, err)
	}

	// 5. Full Service + PostgresStore end-to-end check: OTP proof + upload quota refund on upstream error!
	mock, srv := newMockGlinkServer(t)
	now := t0
	svc, err := glink.NewService(glink.Config{
		BaseURL:           srv.URL,
		APIKey:            mock.apiKey,
		ProjectID:         "proj_1",
		Username:          "kitze",
		ProjectSlug:       "artisto",
		SourceApp:         "artisto",
		EncryptionSecret:  "pg-e2e-secret-32-bytes-minimum-key",
		UploadQuotaBytes:  1024,
		UploadQuotaWindow: 24 * time.Hour,
		Store:             store,
		Now:               func() time.Time { return now },
		ResolveIdentity: func(r *http.Request) (*glink.Caller, error) {
			return &glink.Caller{UserID: "pg_user_1", Email: "pg@example.com", EmailVerified: false}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewService with PostgresStore: %v", err)
	}

	caller := &glink.Caller{UserID: "pg_user_1", Email: "pg@example.com", EmailVerified: false}
	if _, err := svc.VerifyConfirm(ctx, caller, "chal_1", "123456"); err != nil {
		t.Fatalf("VerifyConfirm on Postgres: %v", err)
	}
	stResp, err := svc.GetStatus(ctx, caller)
	if err != nil || !stResp.CanReport || !stResp.EmailVerified || stResp.UnreadChangelogs != 2 {
		t.Fatalf("GetStatus after OTP on Postgres: %+v, err=%v", stResp, err)
	}

	// Mark changelogs seen (unread stays 2), then read chg_1 (unread becomes 1).
	if _, err := svc.MarkChangelogsSeen(ctx, caller, nil); err != nil {
		t.Fatalf("MarkChangelogsSeen on Postgres: %v", err)
	}
	stResp, _ = svc.GetStatus(ctx, caller)
	if stResp.UnseenChangelogs != 0 || stResp.UnreadChangelogs != 2 {
		t.Fatalf("after seen on Postgres: %+v", stResp)
	}
	if _, err := svc.MarkChangelogsRead(ctx, caller, []string{"chg_1"}); err != nil {
		t.Fatalf("MarkChangelogsRead on Postgres: %v", err)
	}
	stResp, _ = svc.GetStatus(ctx, caller)
	if stResp.UnreadChangelogs != 1 {
		t.Fatalf("after read chg_1 on Postgres: %+v", stResp)
	}

	// Upload quota enforcement on Postgres through Service -> 429 on second upload.
	if _, err := svc.CreateUpload(ctx, caller, glink.RequestUploadInput{
		FileName: "a.png", FileType: "image/png", FileSize: 800,
	}); err != nil {
		t.Fatalf("first upload on Postgres: %v", err)
	}
	if _, err := svc.CreateUpload(ctx, caller, glink.RequestUploadInput{
		FileName: "b.png", FileType: "image/png", FileSize: 500,
	}); err == nil {
		t.Fatal("expected 429 quota error on second upload on Postgres")
	}

	// 6. Desktop sessions on Postgres: create, get, touch (clamped by AbsoluteExpiresAt), revoke, expired filter!
	proofExp := t0.Add(24 * time.Hour)
	absExp := t0.Add(40 * 24 * time.Hour)
	if err := store.CreateDesktopSession(ctx, glink.DesktopSession{
		ID:                "dsk_pg_1",
		TokenHash:         glink.SHA256Hex("glk_desk_pg_tok_1"),
		OwnerID:           "kitze/sotto:desk:abc123",
		Email:             "pgdesk@example.com",
		DeviceName:        "Mac Studio",
		EmailProofEnc:     proofEnc,
		ProofExpiresAt:    &proofExp,
		ExpiresAt:         t0.Add(30 * 24 * time.Hour),
		AbsoluteExpiresAt: absExp,
		CreatedAt:         t0,
		UpdatedAt:         t0,
	}); err != nil {
		t.Fatalf("CreateDesktopSession on Postgres: %v", err)
	}
	gotDesk, err := store.GetDesktopSessionByTokenHash(ctx, glink.SHA256Hex("glk_desk_pg_tok_1"))
	if err != nil || gotDesk == nil || gotDesk.OwnerID != "kitze/sotto:desk:abc123" || gotDesk.DeviceName != "Mac Studio" || !gotDesk.AbsoluteExpiresAt.Equal(absExp) {
		t.Fatalf("GetDesktopSessionByTokenHash on Postgres: %+v, err=%v", gotDesk, err)
	}
	// Attempting to slide past AbsoluteExpiresAt (45d > 40d) MUST clamp to absExp!
	newExp := t0.Add(45 * 24 * time.Hour)
	if err := store.TouchDesktopSession(ctx, glink.SHA256Hex("glk_desk_pg_tok_1"), newExp, t0.Add(2*time.Hour)); err != nil {
		t.Fatalf("TouchDesktopSession on Postgres: %v", err)
	}
	gotDesk, _ = store.GetDesktopSessionByTokenHash(ctx, glink.SHA256Hex("glk_desk_pg_tok_1"))
	if gotDesk == nil || !gotDesk.ExpiresAt.Equal(absExp) {
		t.Fatalf("expected touched expires_at clamped to absExp=%v, got %+v", absExp, gotDesk)
	}
	// Session whose absolute_expires_at is already in the past MUST be filtered out even if expires_at is future!
	if err := store.CreateDesktopSession(ctx, glink.DesktopSession{
		ID:                "dsk_pg_absexp",
		TokenHash:         glink.SHA256Hex("glk_desk_pg_tok_absexp"),
		OwnerID:           "kitze/sotto:desk:absexp",
		Email:             "expired@example.com",
		ExpiresAt:         t0.Add(24 * time.Hour),
		AbsoluteExpiresAt: t0.Add(-time.Minute),
		CreatedAt:         t0.Add(-90 * 24 * time.Hour),
		UpdatedAt:         t0,
	}); err != nil {
		t.Fatalf("CreateDesktopSession absexp on Postgres: %v", err)
	}
	if gotAbsExp, err := store.GetDesktopSessionByTokenHash(ctx, glink.SHA256Hex("glk_desk_pg_tok_absexp")); err != nil || gotAbsExp != nil {
		t.Fatalf("expected nil for past absolute_expires_at on Postgres, got %+v err=%v", gotAbsExp, err)
	}
	if err := store.RevokeDesktopSessionByTokenHash(ctx, glink.SHA256Hex("glk_desk_pg_tok_1"), t0.Add(3*time.Hour)); err != nil {
		t.Fatalf("RevokeDesktopSessionByTokenHash on Postgres: %v", err)
	}
	if gotDesk, err := store.GetDesktopSessionByTokenHash(ctx, glink.SHA256Hex("glk_desk_pg_tok_1")); err != nil || gotDesk != nil {
		t.Fatalf("expected nil after revoke on Postgres, got %+v err=%v", gotDesk, err)
	}

	// 7. Desktop OAuth state on Postgres: atomic FOR UPDATE single-use consume & single-delivery poll!
	if err := store.CreateDesktopOAuthState(ctx, glink.DesktopOAuthState{
		StateHash:       glink.SHA256Hex("pg_oauth_state_1"),
		PollTokenHash:   glink.SHA256Hex("pg_oauth_poll_1"),
		OwnerID:         "kitze/sotto:rf:lic_pg",
		CodeVerifierEnc: "enc_ver_pg",
		RedirectURI:     "https://app.example.com/api/glink/kitze/sotto/account/callback",
		DeepLinkURL:     "sotto://glink-connected",
		Status:          glink.DesktopOAuthStatusPending,
		ExpiresAt:       t0.Add(10 * time.Minute),
		CreatedAt:       t0,
	}); err != nil {
		t.Fatalf("CreateDesktopOAuthState on Postgres: %v", err)
	}

	var (
		consumeWG    sync.WaitGroup
		consumeCount atomic.Int32
	)
	for range 6 {
		consumeWG.Add(1)
		go func() {
			defer consumeWG.Done()
			row, err := store.ConsumeDesktopOAuthStateByStateHash(ctx, glink.SHA256Hex("pg_oauth_state_1"), t0.Add(time.Minute))
			if err != nil {
				t.Errorf("ConsumeDesktopOAuthStateByStateHash err: %v", err)
				return
			}
			if row != nil {
				consumeCount.Add(1)
			}
		}()
	}
	consumeWG.Wait()
	if consumeCount.Load() != 1 {
		t.Fatalf("expected exactly 1 FOR UPDATE consume on Postgres, got %d", consumeCount.Load())
	}

	// Wrong owner cannot poll!
	if row, err := store.PollDesktopOAuthState(ctx, glink.SHA256Hex("pg_oauth_poll_1"), "kitze/mindy:rf:lic_pg", t0.Add(time.Minute)); err != nil || row != nil {
		t.Fatalf("expected nil for wrong owner poll on Postgres, got %+v err=%v", row, err)
	}
	// Mark completed, then verify second transition fails with ErrNotPending, and race 6 concurrent polls -> exactly 1 delivers terminal state!
	if err := store.CompleteDesktopOAuthState(ctx, glink.SHA256Hex("pg_oauth_state_1"), glink.DesktopOAuthStatusCompleted, ""); err != nil {
		t.Fatalf("CompleteDesktopOAuthState on Postgres: %v", err)
	}
	if err := store.CompleteDesktopOAuthState(ctx, glink.SHA256Hex("pg_oauth_state_1"), glink.DesktopOAuthStatusFailed, "replay"); !errors.Is(err, glink.ErrNotPending) {
		t.Fatalf("expected ErrNotPending on second CompleteDesktopOAuthState on Postgres, got %v", err)
	}
	var (
		pollWG    sync.WaitGroup
		pollCount atomic.Int32
	)
	for range 6 {
		pollWG.Add(1)
		go func() {
			defer pollWG.Done()
			row, err := store.PollDesktopOAuthState(ctx, glink.SHA256Hex("pg_oauth_poll_1"), "kitze/sotto:rf:lic_pg", t0.Add(2*time.Minute))
			if err != nil {
				t.Errorf("PollDesktopOAuthState err: %v", err)
				return
			}
			if row != nil && row.Status == glink.DesktopOAuthStatusCompleted {
				pollCount.Add(1)
			}
		}()
	}
	pollWG.Wait()
	if pollCount.Load() != 1 {
		t.Fatalf("expected exactly 1 terminal poll delivery on Postgres, got %d", pollCount.Load())
	}

	// 8. MountMulti end-to-end OwnerScope isolation on shared Postgres DB!
	mockSotto, srvSotto := newMockGlinkServer(t)
	mockMindy, srvMindy := newMockGlinkServer(t)
	pgNow := time.Now().UTC().Truncate(time.Second)
	sharedResolver := func(r *http.Request) (*glink.Caller, error) {
		if r.Header.Get("X-App-License-Key") == "lic_pg_multi" {
			return &glink.Caller{
				UserID:        "rf:lic_pg_multi",
				Email:         "multi@example.com",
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
		OwnerScope:             "kitze/sotto:",
		EncryptionSecret:       "pg-multi-secret-32-bytes-minimum-key!",
		PublicBaseURL:          "https://app.example.com",
		EnableDesktopAuth:      true,
		AllowedDeepLinkSchemes: []string{"sotto"},
		Store:                  store,
		Now:                    func() time.Time { return pgNow },
		ResolveIdentity:        sharedResolver,
	})
	if err != nil {
		t.Fatalf("NewService sotto pg: %v", err)
	}
	mindySvc, err := glink.NewService(glink.Config{
		BaseURL:                srvMindy.URL,
		APIKey:                 mockMindy.apiKey,
		ProjectID:              "proj_mindy",
		OwnerScope:             "kitze/mindy:",
		EncryptionSecret:       "pg-multi-secret-32-bytes-minimum-key!",
		PublicBaseURL:          "https://app.example.com",
		EnableDesktopAuth:      true,
		AllowedDeepLinkSchemes: []string{"mindy"},
		Store:                  store,
		Now:                    func() time.Time { return pgNow },
		ResolveIdentity:        sharedResolver,
	})
	if err != nil {
		t.Fatalf("NewService mindy pg: %v", err)
	}

	rt := routing.New()
	glink.MountMulti(rt, "/api/glink", func(_ context.Context, username, slug string) (*glink.Service, error) {
		switch username + "/" + slug {
		case "kitze/sotto":
			return sottoSvc, nil
		case "kitze/mindy":
			return mindySvc, nil
		default:
			return nil, nil
		}
	})
	wh, err := rt.Handler()
	if err != nil {
		t.Fatalf("MountMulti rt.Handler: %v", err)
	}
	mounted := &web.Kernel{Handler: wh}

	// Mark chg_1 read on sotto -> mindy stays unread=2 on same Postgres table!
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/glink/kitze/sotto/changelogs/read", strings.NewReader(`{"ids":["chg_1"]}`))
	req.Header.Set("X-App-License-Key", "lic_pg_multi")
	req.Header.Set("Content-Type", "application/json")
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("pg multi sotto mark read: %d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/glink/kitze/sotto/status", nil)
	req.Header.Set("X-App-License-Key", "lic_pg_multi")
	mounted.ServeHTTP(rec, req)
	var stSotto glink.StatusResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &stSotto)
	if stSotto.UnreadChangelogs != 1 {
		t.Fatalf("expected sotto unread=1 on Postgres, got %+v", stSotto)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/glink/kitze/mindy/status", nil)
	req.Header.Set("X-App-License-Key", "lic_pg_multi")
	mounted.ServeHTTP(rec, req)
	var stMindy glink.StatusResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &stMindy)
	if stMindy.UnreadChangelogs != 2 {
		t.Fatalf("expected mindy isolated unread=2 on Postgres, got %+v", stMindy)
	}

	// Full RFC 8252 desktop OAuth flow on MountMulti + Postgres: links sotto ONLY, mindy stays unlinked!
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/glink/kitze/sotto/desktop/oauth/start", strings.NewReader(`{"deepLinkScheme":"sotto"}`))
	req.Header.Set("X-App-License-Key", "lic_pg_multi")
	req.Header.Set("Content-Type", "application/json")
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("pg multi desktop oauth start: %d %s", rec.Code, rec.Body.String())
	}
	var oauthStart glink.DesktopOAuthStartResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &oauthStart)
	parsedAuth, _ := url.Parse(oauthStart.AuthorizeURL)
	stateParam := parsedAuth.Query().Get("state")

	rec = httptest.NewRecorder()
	mounted.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/glink/kitze/sotto/account/callback?code=valid_auth_code&state="+url.QueryEscape(stateParam), nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("pg multi desktop oauth callback: %d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/glink/kitze/sotto/desktop/oauth/poll?pollToken="+url.QueryEscape(oauthStart.PollToken), nil)
	req.Header.Set("X-App-License-Key", "lic_pg_multi")
	mounted.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"completed"`) {
		t.Fatalf("pg multi desktop oauth poll: %d %s", rec.Code, rec.Body.String())
	}

	// Confirm mindy is still unlinked!
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/glink/kitze/mindy/status", nil)
	req.Header.Set("X-App-License-Key", "lic_pg_multi")
	mounted.ServeHTTP(rec, req)
	stMindy = glink.StatusResponse{}
	_ = json.Unmarshal(rec.Body.Bytes(), &stMindy)
	if stMindy.GlinkAccount != nil {
		t.Fatalf("expected mindy account still nil (isolated from sotto), got %+v", stMindy.GlinkAccount)
	}

	// Concurrent overlapping MarkSeen / MarkRead in opposite item orders must not deadlock (SQLSTATE 40P01).
	fwd := []string{"dl_1", "dl_2", "dl_3", "dl_4", "dl_5", "dl_6", "dl_7", "dl_8"}
	rev := []string{"dl_8", "dl_7", "dl_6", "dl_5", "dl_4", "dl_3", "dl_2", "dl_1"}
	var dlWg sync.WaitGroup
	dlErrs := make(chan error, 64)
	for g := 0; g < 8; g++ {
		dlWg.Add(1)
		go func(id int) {
			defer dlWg.Done()
			for i := 0; i < 8; i++ {
				var err error
				if (id+i)%2 == 0 {
					_, err = store.MarkSeen(ctx, "deadlock_owner", glink.ItemKindChangelog, fwd, time.Now().UTC())
				} else {
					_, err = store.MarkRead(ctx, "deadlock_owner", glink.ItemKindChangelog, rev, time.Now().UTC())
				}
				if err != nil {
					dlErrs <- err
					return
				}
			}
		}(g)
	}
	dlWg.Wait()
	close(dlErrs)
	for err := range dlErrs {
		t.Fatalf("concurrent overlapping MarkSeen/MarkRead failed (possible deadlock): %v", err)
	}
}
