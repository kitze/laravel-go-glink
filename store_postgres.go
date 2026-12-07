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
