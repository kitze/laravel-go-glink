package glink

import (
	"context"
	"errors"
	"strings"
	"time"
)

const maxStoreItemIDs = 500

var (
	// ErrInvalidOwnerID is returned when an empty or blank ownerID is supplied to
	// a Store or Crypto operation.
	ErrInvalidOwnerID = errors.New("glink: owner id is required")
	// ErrTooManyItems is returned when a Store item-state call receives more than
	// 500 item IDs.
	ErrTooManyItems = errors.New("glink: too many item ids")
)

// ItemState tracks per-user seen (bell/thread opened) vs manual read state for
// a changelog release or request thread.
type ItemState struct {
	OwnerID   string
	Kind      string
	ItemID    string
	SeenAt    *time.Time
	ReadAt    *time.Time
	UpdatedAt time.Time
}

// AccountLink stores a host user's linked Glink OAuth account with tokens
// encrypted at rest (HKDF-SHA256 + AES-256-GCM).
type AccountLink struct {
	OwnerID         string
	GlinkUserID     string
	GlinkUsername   string
	GlinkName       string
	GlinkEmail      string
	GlinkAvatarURL  string
	AccessTokenEnc  string
	RefreshTokenEnc string
	TokenExpiresAt  time.Time
	LinkedAt        time.Time
	UpdatedAt       time.Time
}

// EmailProofRecord stores a server-side encrypted verified email OTP proof for
// a host app user whose host email is not verified.
type EmailProofRecord struct {
	OwnerID   string
	Email     string
	ProofEnc  string
	ExpiresAt time.Time
	UpdatedAt time.Time
}

// Store persists host-app state for Glink integration: seen vs. read state,
// encrypted OAuth account links, verified email proofs, and rolling upload quotas.
type Store interface {
	// GetItemStates loads state rows for ownerID and kind matching itemIDs (max 500).
	// Missing item IDs are omitted from the returned map.
	GetItemStates(ctx context.Context, ownerID, kind string, itemIDs []string) (map[string]ItemState, error)
	// MarkSeen sets seen_at = at if not already set, without modifying read_at.
	// Returns count of affected items.
	MarkSeen(ctx context.Context, ownerID, kind string, itemIDs []string, at time.Time) (int, error)
	// MarkRead sets read_at = at and sets seen_at = at if not already set.
	// Returns count of affected items.
	MarkRead(ctx context.Context, ownerID, kind string, itemIDs []string, at time.Time) (int, error)
	// MarkUnread clears read_at (leaving seen_at intact). Returns count of updated rows.
	MarkUnread(ctx context.Context, ownerID, kind string, itemIDs []string, at time.Time) (int, error)

	// GetAccountLink returns the linked Glink account for ownerID, or (nil, nil) if none.
	GetAccountLink(ctx context.Context, ownerID string) (*AccountLink, error)
	// UpsertAccountLink inserts or updates the linked Glink account for link.OwnerID.
	UpsertAccountLink(ctx context.Context, link AccountLink) error
	// DeleteAccountLink removes the linked Glink account for ownerID (idempotent).
	DeleteAccountLink(ctx context.Context, ownerID string) error

	// GetEmailProof returns the non-expired stored verified email proof for ownerID,
	// or (nil, nil) if none exists or it has expired.
	GetEmailProof(ctx context.Context, ownerID string) (*EmailProofRecord, error)
	// UpsertEmailProof inserts or updates the stored verified email proof for rec.OwnerID.
	UpsertEmailProof(ctx context.Context, rec EmailProofRecord) error
	// DeleteEmailProof removes the stored email proof for ownerID (idempotent).
	DeleteEmailProof(ctx context.Context, ownerID string) error

	// ReserveUploadQuota atomically checks whether ownerID can upload bytes
	// within the rolling window without exceeding limitBytes. If allowed, records
	// the reservation and returns (true, newUsedBytes, reservationID, nil);
	// otherwise returns (false, currentUsedBytes, 0, nil).
	ReserveUploadQuota(ctx context.Context, ownerID string, bytes, limitBytes int64, window time.Duration, now time.Time) (allowed bool, usedBytes int64, reservationID int64, err error)
	// ReleaseUploadQuota refunds a previously reserved upload quota entry when
	// the upstream upload creation fails (idempotent).
	ReleaseUploadQuota(ctx context.Context, ownerID string, reservationID int64) error
}

func validateOwnerID(ownerID string) error {
	if strings.TrimSpace(ownerID) == "" {
		return ErrInvalidOwnerID
	}
	return nil
}

func prepareStoreItemIDs(ids []string) ([]string, error) {
	if len(ids) > maxStoreItemIDs {
		return nil, ErrTooManyItems
	}
	return dedupeNonEmptyIDs(ids), nil
}

func dedupeNonEmptyIDs(ids []string) []string {
	if len(ids) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		trimmed := strings.TrimSpace(id)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func isValidItemKind(kind string) bool {
	return kind == ItemKindChangelog || kind == ItemKindRequest
}

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	cp := t.UTC()
	return &cp
}
