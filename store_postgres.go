package glink

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// PostgresStore implements Store against a PostgreSQL *sql.DB (compatible with
// github.com/jackc/pgx/v5/stdlib, lib/pq, or any Postgres database/sql driver).
type PostgresStore struct {
	db *sql.DB
}

// NewPostgresStore creates a PostgresStore backed by db.
func NewPostgresStore(db *sql.DB) (*PostgresStore, error) {
	if db == nil {
		return nil, errors.New("glink: postgres db must not be nil")
	}
	return &PostgresStore{db: db}, nil
}

const autoMigrateSQL = `
CREATE TABLE IF NOT EXISTS glink_item_states (
	owner_id TEXT NOT NULL CHECK (owner_id <> '' AND btrim(owner_id) <> ''),
	kind TEXT NOT NULL CHECK (kind IN ('changelog', 'request')),
	item_id TEXT NOT NULL,
	seen_at TIMESTAMPTZ,
	read_at TIMESTAMPTZ,
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	PRIMARY KEY (owner_id, kind, item_id)
);

CREATE INDEX IF NOT EXISTS idx_glink_item_states_owner_kind
	ON glink_item_states (owner_id, kind);

CREATE TABLE IF NOT EXISTS glink_account_links (
	owner_id TEXT PRIMARY KEY CHECK (owner_id <> '' AND btrim(owner_id) <> ''),
	glink_user_id TEXT NOT NULL,
	glink_username TEXT NOT NULL DEFAULT '',
	glink_name TEXT NOT NULL DEFAULT '',
	glink_email TEXT NOT NULL,
	glink_avatar_url TEXT NOT NULL DEFAULT '',
	access_token_enc TEXT NOT NULL,
	refresh_token_enc TEXT NOT NULL,
	token_expires_at TIMESTAMPTZ NOT NULL,
	linked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS glink_email_proofs (
	owner_id TEXT PRIMARY KEY CHECK (owner_id <> '' AND btrim(owner_id) <> ''),
	email TEXT NOT NULL,
	proof_enc TEXT NOT NULL,
	expires_at TIMESTAMPTZ NOT NULL,
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS glink_upload_quotas (
	id BIGSERIAL PRIMARY KEY,
	owner_id TEXT NOT NULL CHECK (owner_id <> '' AND btrim(owner_id) <> ''),
	bytes BIGINT NOT NULL CHECK (bytes >= 0),
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_glink_upload_quotas_owner_created
	ON glink_upload_quotas (owner_id, created_at);

CREATE TABLE IF NOT EXISTS glink_desktop_sessions (
	id TEXT PRIMARY KEY,
	token_hash TEXT UNIQUE NOT NULL,
	owner_id TEXT NOT NULL CHECK (owner_id <> '' AND btrim(owner_id) <> ''),
	email TEXT NOT NULL,
	device_name TEXT NOT NULL DEFAULT '',
	email_proof_enc TEXT NOT NULL DEFAULT '',
	proof_expires_at TIMESTAMPTZ,
	expires_at TIMESTAMPTZ NOT NULL,
	absolute_expires_at TIMESTAMPTZ,
	revoked_at TIMESTAMPTZ,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE glink_desktop_sessions ADD COLUMN IF NOT EXISTS absolute_expires_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_glink_desktop_sessions_owner
	ON glink_desktop_sessions (owner_id);

CREATE TABLE IF NOT EXISTS glink_desktop_oauth_states (
	state_hash TEXT PRIMARY KEY,
	poll_token_hash TEXT UNIQUE NOT NULL,
	owner_id TEXT NOT NULL CHECK (owner_id <> '' AND btrim(owner_id) <> ''),
	code_verifier_enc TEXT NOT NULL,
	redirect_uri TEXT NOT NULL,
	deep_link_url TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL CHECK (status IN ('pending', 'completed', 'failed')),
	error_msg TEXT NOT NULL DEFAULT '',
	expires_at TIMESTAMPTZ NOT NULL,
	consumed_at TIMESTAMPTZ,
	delivered_at TIMESTAMPTZ,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_glink_desktop_oauth_states_owner
	ON glink_desktop_oauth_states (owner_id);
`

// AutoMigrate creates all required Glink host-app tables and indexes if they do
// not already exist. Safe to run on startup.
func (p *PostgresStore) AutoMigrate(ctx context.Context) error {
	_, err := p.db.ExecContext(ctx, autoMigrateSQL)
	if err != nil {
		return fmt.Errorf("glink: postgres auto-migrate: %w", err)
	}
	return nil
}

func (p *PostgresStore) GetItemStates(ctx context.Context, ownerID, kind string, itemIDs []string) (map[string]ItemState, error) {
	if err := validateOwnerID(ownerID); err != nil {
		return nil, err
	}
	if !isValidItemKind(kind) {
		return nil, fmt.Errorf("glink: invalid item kind %q", kind)
	}
	ids, err := prepareStoreItemIDs(itemIDs)
	if err != nil {
		return nil, err
	}
	out := make(map[string]ItemState, len(ids))
	if len(ids) == 0 {
		return out, nil
	}

	args := make([]any, 0, len(ids)+2)
	args = append(args, ownerID, kind)
	placeholders := make([]string, len(ids))
	for i, id := range ids {
		args = append(args, id)
		placeholders[i] = fmt.Sprintf("$%d", i+3)
	}

	query := fmt.Sprintf(`
		SELECT owner_id, kind, item_id, seen_at, read_at, updated_at
		FROM glink_item_states
		WHERE owner_id = $1 AND kind = $2 AND item_id IN (%s)
	`, strings.Join(placeholders, ", "))

	rows, err := p.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("glink: get item states: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			st     ItemState
			seenAt sql.NullTime
			readAt sql.NullTime
		)
		if err := rows.Scan(&st.OwnerID, &st.Kind, &st.ItemID, &seenAt, &readAt, &st.UpdatedAt); err != nil {
			return nil, fmt.Errorf("glink: scan item state: %w", err)
		}
		if seenAt.Valid {
			t := seenAt.Time.UTC()
			st.SeenAt = &t
		}
		if readAt.Valid {
			t := readAt.Time.UTC()
			st.ReadAt = &t
		}
		st.UpdatedAt = st.UpdatedAt.UTC()
		out[st.ItemID] = st
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("glink: iterate item states: %w", err)
	}
	return out, nil
}

func (p *PostgresStore) MarkSeen(ctx context.Context, ownerID, kind string, itemIDs []string, at time.Time) (int, error) {
	if err := validateOwnerID(ownerID); err != nil {
		return 0, err
	}
	if !isValidItemKind(kind) {
		return 0, fmt.Errorf("glink: invalid item kind %q", kind)
	}
	ids, err := prepareStoreItemIDs(itemIDs)
	if err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, nil
	}
	ts := at.UTC()

	args := make([]any, 0, len(ids)+3)
	args = append(args, ownerID, kind, ts)
	values := make([]string, len(ids))
	for i, id := range ids {
		args = append(args, id)
		values[i] = fmt.Sprintf("($1, $2, $%d, $3, NULL, $3)", i+4)
	}

	query := fmt.Sprintf(`
		INSERT INTO glink_item_states (owner_id, kind, item_id, seen_at, read_at, updated_at)
		VALUES %s
		ON CONFLICT (owner_id, kind, item_id) DO UPDATE
		SET seen_at = COALESCE(glink_item_states.seen_at, EXCLUDED.seen_at),
		    updated_at = EXCLUDED.updated_at
	`, strings.Join(values, ", "))

	if _, err := p.db.ExecContext(ctx, query, args...); err != nil {
		return 0, fmt.Errorf("glink: mark seen exec: %w", err)
	}
	return len(ids), nil
}

func (p *PostgresStore) MarkRead(ctx context.Context, ownerID, kind string, itemIDs []string, at time.Time) (int, error) {
	if err := validateOwnerID(ownerID); err != nil {
		return 0, err
	}
	if !isValidItemKind(kind) {
		return 0, fmt.Errorf("glink: invalid item kind %q", kind)
	}
	ids, err := prepareStoreItemIDs(itemIDs)
	if err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, nil
	}
	ts := at.UTC()

	args := make([]any, 0, len(ids)+3)
	args = append(args, ownerID, kind, ts)
	values := make([]string, len(ids))
	for i, id := range ids {
		args = append(args, id)
		values[i] = fmt.Sprintf("($1, $2, $%d, $3, $3, $3)", i+4)
	}

	query := fmt.Sprintf(`
		INSERT INTO glink_item_states (owner_id, kind, item_id, seen_at, read_at, updated_at)
		VALUES %s
		ON CONFLICT (owner_id, kind, item_id) DO UPDATE
		SET seen_at = COALESCE(glink_item_states.seen_at, EXCLUDED.seen_at),
		    read_at = EXCLUDED.read_at,
		    updated_at = EXCLUDED.updated_at
	`, strings.Join(values, ", "))

	if _, err := p.db.ExecContext(ctx, query, args...); err != nil {
		return 0, fmt.Errorf("glink: mark read exec: %w", err)
	}
	return len(ids), nil
}

func (p *PostgresStore) MarkUnread(ctx context.Context, ownerID, kind string, itemIDs []string, at time.Time) (int, error) {
	if err := validateOwnerID(ownerID); err != nil {
		return 0, err
	}
	if !isValidItemKind(kind) {
		return 0, fmt.Errorf("glink: invalid item kind %q", kind)
	}
	ids, err := prepareStoreItemIDs(itemIDs)
	if err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, nil
	}
	ts := at.UTC()

	args := make([]any, 0, len(ids)+3)
	args = append(args, ownerID, kind, ts)
	placeholders := make([]string, len(ids))
	for i, id := range ids {
		args = append(args, id)
		placeholders[i] = fmt.Sprintf("$%d", i+4)
	}

	query := fmt.Sprintf(`
		UPDATE glink_item_states
		SET read_at = NULL, updated_at = $3
		WHERE owner_id = $1 AND kind = $2 AND read_at IS NOT NULL AND item_id IN (%s)
	`, strings.Join(placeholders, ", "))

	res, err := p.db.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, fmt.Errorf("glink: mark unread: %w", err)
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

func (p *PostgresStore) GetAccountLink(ctx context.Context, ownerID string) (*AccountLink, error) {
	if err := validateOwnerID(ownerID); err != nil {
		return nil, err
	}
	var link AccountLink
	err := p.db.QueryRowContext(ctx, `
		SELECT owner_id, glink_user_id, glink_username, glink_name, glink_email,
		       glink_avatar_url, access_token_enc, refresh_token_enc,
		       token_expires_at, linked_at, updated_at
		FROM glink_account_links
		WHERE owner_id = $1
	`, ownerID).Scan(
		&link.OwnerID,
		&link.GlinkUserID,
		&link.GlinkUsername,
		&link.GlinkName,
		&link.GlinkEmail,
		&link.GlinkAvatarURL,
		&link.AccessTokenEnc,
		&link.RefreshTokenEnc,
		&link.TokenExpiresAt,
		&link.LinkedAt,
		&link.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("glink: get account link: %w", err)
	}
	link.TokenExpiresAt = link.TokenExpiresAt.UTC()
	link.LinkedAt = link.LinkedAt.UTC()
	link.UpdatedAt = link.UpdatedAt.UTC()
	return &link, nil
}

func (p *PostgresStore) UpsertAccountLink(ctx context.Context, link AccountLink) error {
	if err := validateOwnerID(link.OwnerID); err != nil {
		return err
	}
	now := time.Now().UTC()
	linkedAt := link.LinkedAt.UTC()
	if link.LinkedAt.IsZero() {
		linkedAt = now
	}
	updatedAt := link.UpdatedAt.UTC()
	if link.UpdatedAt.IsZero() {
		updatedAt = now
	}

	_, err := p.db.ExecContext(ctx, `
		INSERT INTO glink_account_links (
			owner_id, glink_user_id, glink_username, glink_name, glink_email,
			glink_avatar_url, access_token_enc, refresh_token_enc,
			token_expires_at, linked_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		ON CONFLICT (owner_id) DO UPDATE SET
			glink_user_id = EXCLUDED.glink_user_id,
			glink_username = EXCLUDED.glink_username,
			glink_name = EXCLUDED.glink_name,
			glink_email = EXCLUDED.glink_email,
			glink_avatar_url = EXCLUDED.glink_avatar_url,
			access_token_enc = EXCLUDED.access_token_enc,
			refresh_token_enc = EXCLUDED.refresh_token_enc,
			token_expires_at = EXCLUDED.token_expires_at,
			updated_at = EXCLUDED.updated_at
	`,
		link.OwnerID,
		link.GlinkUserID,
		link.GlinkUsername,
		link.GlinkName,
		link.GlinkEmail,
		link.GlinkAvatarURL,
		link.AccessTokenEnc,
		link.RefreshTokenEnc,
		link.TokenExpiresAt.UTC(),
		linkedAt,
		updatedAt,
	)
	if err != nil {
		return fmt.Errorf("glink: upsert account link: %w", err)
	}
	return nil
}

func (p *PostgresStore) DeleteAccountLink(ctx context.Context, ownerID string) error {
	if err := validateOwnerID(ownerID); err != nil {
		return err
	}
	_, err := p.db.ExecContext(ctx, `DELETE FROM glink_account_links WHERE owner_id = $1`, ownerID)
	if err != nil {
		return fmt.Errorf("glink: delete account link: %w", err)
	}
	return nil
}

func (p *PostgresStore) GetEmailProof(ctx context.Context, ownerID string) (*EmailProofRecord, error) {
	if err := validateOwnerID(ownerID); err != nil {
		return nil, err
	}
	var rec EmailProofRecord
	err := p.db.QueryRowContext(ctx, `
		SELECT owner_id, email, proof_enc, expires_at, updated_at
		FROM glink_email_proofs
		WHERE owner_id = $1 AND expires_at > NOW()
	`, ownerID).Scan(&rec.OwnerID, &rec.Email, &rec.ProofEnc, &rec.ExpiresAt, &rec.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("glink: get email proof: %w", err)
	}
	rec.ExpiresAt = rec.ExpiresAt.UTC()
	rec.UpdatedAt = rec.UpdatedAt.UTC()
	return &rec, nil
}

func (p *PostgresStore) UpsertEmailProof(ctx context.Context, rec EmailProofRecord) error {
	if err := validateOwnerID(rec.OwnerID); err != nil {
		return err
	}
	updatedAt := rec.UpdatedAt.UTC()
	if rec.UpdatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	_, err := p.db.ExecContext(ctx, `
		INSERT INTO glink_email_proofs (owner_id, email, proof_enc, expires_at, updated_at)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (owner_id) DO UPDATE SET
			email = EXCLUDED.email,
			proof_enc = EXCLUDED.proof_enc,
			expires_at = EXCLUDED.expires_at,
			updated_at = EXCLUDED.updated_at
	`, rec.OwnerID, rec.Email, rec.ProofEnc, rec.ExpiresAt.UTC(), updatedAt)
	if err != nil {
		return fmt.Errorf("glink: upsert email proof: %w", err)
	}
	return nil
}

func (p *PostgresStore) DeleteEmailProof(ctx context.Context, ownerID string) error {
	if err := validateOwnerID(ownerID); err != nil {
		return err
	}
	_, err := p.db.ExecContext(ctx, `DELETE FROM glink_email_proofs WHERE owner_id = $1`, ownerID)
	if err != nil {
		return fmt.Errorf("glink: delete email proof: %w", err)
	}
	return nil
}

func (p *PostgresStore) ReserveUploadQuota(ctx context.Context, ownerID string, bytes, limitBytes int64, window time.Duration, now time.Time) (bool, int64, int64, error) {
	if err := validateOwnerID(ownerID); err != nil {
		return false, 0, 0, err
	}
	if bytes < 0 || limitBytes < 0 {
		return false, 0, 0, fmt.Errorf("glink: invalid upload quota parameters")
	}
	ts := now.UTC()
	cutoff := ts.Add(-window)

	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return false, 0, 0, fmt.Errorf("glink: upload quota begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "glink_upload_quota:"+ownerID); err != nil {
		return false, 0, 0, fmt.Errorf("glink: upload quota advisory lock: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM glink_upload_quotas WHERE owner_id = $1 AND created_at < $2`, ownerID, cutoff); err != nil {
		return false, 0, 0, fmt.Errorf("glink: upload quota prune: %w", err)
	}

	var used int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(bytes), 0) FROM glink_upload_quotas WHERE owner_id = $1 AND created_at >= $2`, ownerID, cutoff).Scan(&used); err != nil {
		return false, 0, 0, fmt.Errorf("glink: upload quota sum: %w", err)
	}

	if used+bytes > limitBytes {
		if err := tx.Commit(); err != nil {
			return false, used, 0, fmt.Errorf("glink: upload quota commit prune: %w", err)
		}
		return false, used, 0, nil
	}

	var reservationID int64
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO glink_upload_quotas (owner_id, bytes, created_at)
		VALUES ($1, $2, $3)
		RETURNING id
	`, ownerID, bytes, ts).Scan(&reservationID); err != nil {
		return false, 0, 0, fmt.Errorf("glink: upload quota insert: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return false, 0, 0, fmt.Errorf("glink: upload quota commit: %w", err)
	}
	return true, used + bytes, reservationID, nil
}

func (p *PostgresStore) ReleaseUploadQuota(ctx context.Context, ownerID string, reservationID int64) error {
	if err := validateOwnerID(ownerID); err != nil {
		return err
	}
	if reservationID <= 0 {
		return nil
	}
	if _, err := p.db.ExecContext(ctx, `DELETE FROM glink_upload_quotas WHERE id = $1 AND owner_id = $2`, reservationID, ownerID); err != nil {
		return fmt.Errorf("glink: release upload quota: %w", err)
	}
	return nil
}

func (p *PostgresStore) CreateDesktopSession(ctx context.Context, sess DesktopSession) error {
	if err := validateOwnerID(sess.OwnerID); err != nil {
		return err
	}
	if strings.TrimSpace(sess.ID) == "" || strings.TrimSpace(sess.TokenHash) == "" || strings.TrimSpace(sess.Email) == "" {
		return fmt.Errorf("glink: invalid desktop session")
	}
	now := time.Now().UTC()
	createdAt := sess.CreatedAt.UTC()
	if sess.CreatedAt.IsZero() {
		createdAt = now
	}
	updatedAt := sess.UpdatedAt.UTC()
	if sess.UpdatedAt.IsZero() {
		updatedAt = now
	}
	var proofExp any
	if sess.ProofExpiresAt != nil {
		proofExp = sess.ProofExpiresAt.UTC()
	}
	var absExp any
	if !sess.AbsoluteExpiresAt.IsZero() {
		absExp = sess.AbsoluteExpiresAt.UTC()
	}
	var revokedAt any
	if sess.RevokedAt != nil {
		revokedAt = sess.RevokedAt.UTC()
	}

	_, err := p.db.ExecContext(ctx, `
		INSERT INTO glink_desktop_sessions (
			id, token_hash, owner_id, email, device_name,
			email_proof_enc, proof_expires_at, expires_at, absolute_expires_at,
			revoked_at, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
	`,
		sess.ID,
		sess.TokenHash,
		sess.OwnerID,
		sess.Email,
		sess.DeviceName,
		sess.EmailProofEnc,
		proofExp,
		sess.ExpiresAt.UTC(),
		absExp,
		revokedAt,
		createdAt,
		updatedAt,
	)
	if err != nil {
		return fmt.Errorf("glink: create desktop session: %w", err)
	}
	return nil
}

func (p *PostgresStore) GetDesktopSessionByTokenHash(ctx context.Context, tokenHash string) (*DesktopSession, error) {
	if strings.TrimSpace(tokenHash) == "" {
		return nil, nil
	}
	var (
		sess              DesktopSession
		proofExpiresAt    sql.NullTime
		absoluteExpiresAt sql.NullTime
		revokedAt         sql.NullTime
	)
	err := p.db.QueryRowContext(ctx, `
		SELECT id, token_hash, owner_id, email, device_name,
		       email_proof_enc, proof_expires_at, expires_at, absolute_expires_at,
		       revoked_at, created_at, updated_at
		FROM glink_desktop_sessions
		WHERE token_hash = $1
		  AND revoked_at IS NULL
		  AND expires_at > NOW()
		  AND (absolute_expires_at IS NULL OR absolute_expires_at > NOW())
	`, tokenHash).Scan(
		&sess.ID,
		&sess.TokenHash,
		&sess.OwnerID,
		&sess.Email,
		&sess.DeviceName,
		&sess.EmailProofEnc,
		&proofExpiresAt,
		&sess.ExpiresAt,
		&absoluteExpiresAt,
		&revokedAt,
		&sess.CreatedAt,
		&sess.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("glink: get desktop session: %w", err)
	}
	if proofExpiresAt.Valid {
		t := proofExpiresAt.Time.UTC()
		sess.ProofExpiresAt = &t
	}
	if absoluteExpiresAt.Valid {
		sess.AbsoluteExpiresAt = absoluteExpiresAt.Time.UTC()
	}
	if revokedAt.Valid {
		t := revokedAt.Time.UTC()
		sess.RevokedAt = &t
	}
	sess.ExpiresAt = sess.ExpiresAt.UTC()
	sess.CreatedAt = sess.CreatedAt.UTC()
	sess.UpdatedAt = sess.UpdatedAt.UTC()
	return &sess, nil
}

func (p *PostgresStore) TouchDesktopSession(ctx context.Context, tokenHash string, newExpiresAt, now time.Time) error {
	if strings.TrimSpace(tokenHash) == "" {
		return nil
	}
	_, err := p.db.ExecContext(ctx, `
		UPDATE glink_desktop_sessions
		SET expires_at = CASE
		        WHEN absolute_expires_at IS NOT NULL AND $2 > absolute_expires_at THEN absolute_expires_at
		        ELSE $2
		    END,
		    updated_at = $3
		WHERE token_hash = $1
		  AND revoked_at IS NULL
		  AND expires_at > $3
		  AND (absolute_expires_at IS NULL OR absolute_expires_at > $3)
	`, tokenHash, newExpiresAt.UTC(), now.UTC())
	if err != nil {
		return fmt.Errorf("glink: touch desktop session: %w", err)
	}
	return nil
}

func (p *PostgresStore) RevokeDesktopSessionByTokenHash(ctx context.Context, tokenHash string, revokedAt time.Time) error {
	if strings.TrimSpace(tokenHash) == "" {
		return nil
	}
	ts := revokedAt.UTC()
	_, err := p.db.ExecContext(ctx, `
		UPDATE glink_desktop_sessions
		SET revoked_at = COALESCE(revoked_at, $2), updated_at = $2
		WHERE token_hash = $1
	`, tokenHash, ts)
	if err != nil {
		return fmt.Errorf("glink: revoke desktop session: %w", err)
	}
	return nil
}

func (p *PostgresStore) CreateDesktopOAuthState(ctx context.Context, st DesktopOAuthState) error {
	if err := validateOwnerID(st.OwnerID); err != nil {
		return err
	}
	if strings.TrimSpace(st.StateHash) == "" || strings.TrimSpace(st.PollTokenHash) == "" || strings.TrimSpace(st.CodeVerifierEnc) == "" || strings.TrimSpace(st.RedirectURI) == "" {
		return fmt.Errorf("glink: invalid desktop oauth state")
	}
	if st.Status == "" {
		st.Status = DesktopOAuthStatusPending
	}
	if !isValidDesktopOAuthStatus(st.Status) {
		return fmt.Errorf("glink: invalid desktop oauth status %q", st.Status)
	}
	createdAt := st.CreatedAt.UTC()
	if st.CreatedAt.IsZero() {
		createdAt = time.Now().UTC()
	}

	_, err := p.db.ExecContext(ctx, `
		INSERT INTO glink_desktop_oauth_states (
			state_hash, poll_token_hash, owner_id, code_verifier_enc,
			redirect_uri, deep_link_url, status, error_msg,
			expires_at, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`,
		st.StateHash,
		st.PollTokenHash,
		st.OwnerID,
		st.CodeVerifierEnc,
		st.RedirectURI,
		st.DeepLinkURL,
		st.Status,
		st.ErrorMsg,
		st.ExpiresAt.UTC(),
		createdAt,
	)
	if err != nil {
		return fmt.Errorf("glink: create desktop oauth state: %w", err)
	}
	return nil
}

func (p *PostgresStore) ConsumeDesktopOAuthStateByStateHash(ctx context.Context, stateHash string, now time.Time) (*DesktopOAuthState, error) {
	if strings.TrimSpace(stateHash) == "" {
		return nil, nil
	}
	ts := now.UTC()

	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("glink: consume desktop oauth state begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var (
		st          DesktopOAuthState
		consumedAt  sql.NullTime
		deliveredAt sql.NullTime
	)
	err = tx.QueryRowContext(ctx, `
		SELECT state_hash, poll_token_hash, owner_id, code_verifier_enc,
		       redirect_uri, deep_link_url, status, error_msg,
		       expires_at, consumed_at, delivered_at, created_at
		FROM glink_desktop_oauth_states
		WHERE state_hash = $1
		FOR UPDATE
	`, stateHash).Scan(
		&st.StateHash,
		&st.PollTokenHash,
		&st.OwnerID,
		&st.CodeVerifierEnc,
		&st.RedirectURI,
		&st.DeepLinkURL,
		&st.Status,
		&st.ErrorMsg,
		&st.ExpiresAt,
		&consumedAt,
		&deliveredAt,
		&st.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("glink: consume desktop oauth state select: %w", err)
	}

	st.ExpiresAt = st.ExpiresAt.UTC()
	st.CreatedAt = st.CreatedAt.UTC()
	if consumedAt.Valid || !st.ExpiresAt.After(ts) {
		return nil, nil
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE glink_desktop_oauth_states
		SET consumed_at = $2
		WHERE state_hash = $1
	`, stateHash, ts); err != nil {
		return nil, fmt.Errorf("glink: consume desktop oauth state update: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("glink: consume desktop oauth state commit: %w", err)
	}
	st.ConsumedAt = cloneTimePtr(&ts)
	if deliveredAt.Valid {
		t := deliveredAt.Time.UTC()
		st.DeliveredAt = &t
	}
	return &st, nil
}

func (p *PostgresStore) CompleteDesktopOAuthState(ctx context.Context, stateHash, status, errorMsg string) error {
	if strings.TrimSpace(stateHash) == "" {
		return fmt.Errorf("glink: state hash is required")
	}
	if !isTerminalDesktopOAuthStatus(status) {
		return fmt.Errorf("glink: invalid terminal desktop oauth status %q", status)
	}
	res, err := p.db.ExecContext(ctx, `
		UPDATE glink_desktop_oauth_states
		SET status = $2, error_msg = $3
		WHERE state_hash = $1 AND status = 'pending'
	`, stateHash, status, errorMsg)
	if err != nil {
		return fmt.Errorf("glink: complete desktop oauth state: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("glink: complete desktop oauth state rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotPending
	}
	return nil
}

func (p *PostgresStore) PollDesktopOAuthState(ctx context.Context, pollTokenHash, ownerID string, now time.Time) (*DesktopOAuthState, error) {
	if err := validateOwnerID(ownerID); err != nil {
		return nil, err
	}
	if strings.TrimSpace(pollTokenHash) == "" {
		return nil, nil
	}
	ts := now.UTC()

	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("glink: poll desktop oauth state begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var (
		st          DesktopOAuthState
		consumedAt  sql.NullTime
		deliveredAt sql.NullTime
	)
	err = tx.QueryRowContext(ctx, `
		SELECT state_hash, poll_token_hash, owner_id, code_verifier_enc,
		       redirect_uri, deep_link_url, status, error_msg,
		       expires_at, consumed_at, delivered_at, created_at
		FROM glink_desktop_oauth_states
		WHERE poll_token_hash = $1 AND owner_id = $2
		FOR UPDATE
	`, pollTokenHash, ownerID).Scan(
		&st.StateHash,
		&st.PollTokenHash,
		&st.OwnerID,
		&st.CodeVerifierEnc,
		&st.RedirectURI,
		&st.DeepLinkURL,
		&st.Status,
		&st.ErrorMsg,
		&st.ExpiresAt,
		&consumedAt,
		&deliveredAt,
		&st.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("glink: poll desktop oauth state select: %w", err)
	}

	st.ExpiresAt = st.ExpiresAt.UTC()
	st.CreatedAt = st.CreatedAt.UTC()
	if deliveredAt.Valid || !st.ExpiresAt.After(ts) {
		return nil, nil
	}
	if consumedAt.Valid {
		t := consumedAt.Time.UTC()
		st.ConsumedAt = &t
	}

	if isTerminalDesktopOAuthStatus(st.Status) {
		if _, err := tx.ExecContext(ctx, `
			UPDATE glink_desktop_oauth_states
			SET delivered_at = $2
			WHERE poll_token_hash = $1
		`, pollTokenHash, ts); err != nil {
			return nil, fmt.Errorf("glink: poll desktop oauth state mark delivered: %w", err)
		}
		st.DeliveredAt = cloneTimePtr(&ts)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("glink: poll desktop oauth state commit: %w", err)
	}
	return &st, nil
}

// CompleteDesktopOAuthWithAccountLink atomically persists link and transitions
// the pending desktop OAuth state row to "completed" in one SQL transaction.
func (p *PostgresStore) CompleteDesktopOAuthWithAccountLink(ctx context.Context, stateHash string, link AccountLink) error {
	if strings.TrimSpace(stateHash) == "" {
		return fmt.Errorf("glink: state hash is required")
	}
	if err := validateOwnerID(link.OwnerID); err != nil {
		return err
	}

	now := time.Now().UTC()
	linkedAt := link.LinkedAt.UTC()
	if link.LinkedAt.IsZero() {
		linkedAt = now
	}
	updatedAt := link.UpdatedAt.UTC()
	if link.UpdatedAt.IsZero() {
		updatedAt = now
	}

	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("glink: complete desktop oauth begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		UPDATE glink_desktop_oauth_states
		SET status = $2, error_msg = ''
		WHERE state_hash = $1 AND status = 'pending'
	`, stateHash, DesktopOAuthStatusCompleted)
	if err != nil {
		return fmt.Errorf("glink: complete desktop oauth state: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("glink: complete desktop oauth state rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotPending
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO glink_account_links (
			owner_id, glink_user_id, glink_username, glink_name, glink_email,
			glink_avatar_url, access_token_enc, refresh_token_enc,
			token_expires_at, linked_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		ON CONFLICT (owner_id) DO UPDATE SET
			glink_user_id = EXCLUDED.glink_user_id,
			glink_username = EXCLUDED.glink_username,
			glink_name = EXCLUDED.glink_name,
			glink_email = EXCLUDED.glink_email,
			glink_avatar_url = EXCLUDED.glink_avatar_url,
			access_token_enc = EXCLUDED.access_token_enc,
			refresh_token_enc = EXCLUDED.refresh_token_enc,
			token_expires_at = EXCLUDED.token_expires_at,
			updated_at = EXCLUDED.updated_at
	`,
		link.OwnerID,
		link.GlinkUserID,
		link.GlinkUsername,
		link.GlinkName,
		link.GlinkEmail,
		link.GlinkAvatarURL,
		link.AccessTokenEnc,
		link.RefreshTokenEnc,
		link.TokenExpiresAt.UTC(),
		linkedAt,
		updatedAt,
	); err != nil {
		return fmt.Errorf("glink: upsert account link: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("glink: complete desktop oauth commit: %w", err)
	}
	return nil
}

// PollDesktopOAuthStateWithAccount atomically reads the desktop OAuth state and
// (when status == "completed") the linked account inside one SQL transaction,
// setting delivered_at only after all required reads succeed.
func (p *PostgresStore) PollDesktopOAuthStateWithAccount(ctx context.Context, pollTokenHash, ownerID string, now time.Time) (*DesktopOAuthState, *AccountLink, error) {
	if err := validateOwnerID(ownerID); err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(pollTokenHash) == "" {
		return nil, nil, nil
	}
	ts := now.UTC()

	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("glink: poll desktop oauth state begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var (
		st          DesktopOAuthState
		consumedAt  sql.NullTime
		deliveredAt sql.NullTime
	)
	err = tx.QueryRowContext(ctx, `
		SELECT state_hash, poll_token_hash, owner_id, code_verifier_enc,
		       redirect_uri, deep_link_url, status, error_msg,
		       expires_at, consumed_at, delivered_at, created_at
		FROM glink_desktop_oauth_states
		WHERE poll_token_hash = $1 AND owner_id = $2
		FOR UPDATE
	`, pollTokenHash, ownerID).Scan(
		&st.StateHash,
		&st.PollTokenHash,
		&st.OwnerID,
		&st.CodeVerifierEnc,
		&st.RedirectURI,
		&st.DeepLinkURL,
		&st.Status,
		&st.ErrorMsg,
		&st.ExpiresAt,
		&consumedAt,
		&deliveredAt,
		&st.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("glink: poll desktop oauth state select: %w", err)
	}

	st.ExpiresAt = st.ExpiresAt.UTC()
	st.CreatedAt = st.CreatedAt.UTC()
	if deliveredAt.Valid || !st.ExpiresAt.After(ts) {
		return nil, nil, nil
	}
	if consumedAt.Valid {
		t := consumedAt.Time.UTC()
		st.ConsumedAt = &t
	}

	var linkPtr *AccountLink
	if st.Status == DesktopOAuthStatusCompleted {
		var link AccountLink
		err = tx.QueryRowContext(ctx, `
			SELECT owner_id, glink_user_id, glink_username, glink_name, glink_email,
			       glink_avatar_url, access_token_enc, refresh_token_enc,
			       token_expires_at, linked_at, updated_at
			FROM glink_account_links
			WHERE owner_id = $1
		`, ownerID).Scan(
			&link.OwnerID,
			&link.GlinkUserID,
			&link.GlinkUsername,
			&link.GlinkName,
			&link.GlinkEmail,
			&link.GlinkAvatarURL,
			&link.AccessTokenEnc,
			&link.RefreshTokenEnc,
			&link.TokenExpiresAt,
			&link.LinkedAt,
			&link.UpdatedAt,
		)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, nil, fmt.Errorf("glink: poll desktop oauth get account link: %w", err)
		}
		if err == nil {
			link.TokenExpiresAt = link.TokenExpiresAt.UTC()
			link.LinkedAt = link.LinkedAt.UTC()
			link.UpdatedAt = link.UpdatedAt.UTC()
			linkPtr = &link
		}
	}

	if isTerminalDesktopOAuthStatus(st.Status) {
		if _, err := tx.ExecContext(ctx, `
			UPDATE glink_desktop_oauth_states
			SET delivered_at = $2
			WHERE poll_token_hash = $1
		`, pollTokenHash, ts); err != nil {
			return nil, nil, fmt.Errorf("glink: poll desktop oauth state mark delivered: %w", err)
		}
		st.DeliveredAt = cloneTimePtr(&ts)
	}

	if err := tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("glink: poll desktop oauth state commit: %w", err)
	}
	return &st, linkPtr, nil
}
