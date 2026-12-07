package glink_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	glink "github.com/kitze/laravel-go-glink"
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
	for _, tbl := range []string{"glink_item_states", "glink_account_links", "glink_email_proofs", "glink_upload_quotas"} {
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
}
