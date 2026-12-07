package glink

import (
	"context"
	"strings"
	"time"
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
	// GetItemStates loads state rows for ownerID and kind matching itemIDs.
	// Missing item IDs are omitted from the returned map.
	GetItemStates(ctx context.Context, ownerID, kind string, itemIDs []string) (map[string]ItemState, error)
	// MarkSeen sets seen_at = at without modifying read_at. Returns count of affected items.
	MarkSeen(ctx context.Context, ownerID, kind string, itemIDs []string, at time.Time) (int, error)
	// MarkRead sets both read_at = at and seen_at = at. Returns count of affected items.
	MarkRead(ctx context.Context, ownerID, kind string, itemIDs []string, at time.Time) (int, error)
	// MarkUnread clears read_at (leaving seen_at intact). Returns count of updated rows.
	MarkUnread(ctx context.Context, ownerID, kind string, itemIDs []string, at time.Time) (int, error)

	// GetAccountLink returns the linked Glink account for ownerID, or (nil, nil) if none.
	GetAccountLink(ctx context.Context, ownerID string) (*AccountLink, error)
	// UpsertAccountLink inserts or updates the linked Glink account for link.OwnerID.
	UpsertAccountLink(ctx context.Context, link AccountLink) error
	// DeleteAccountLink removes the linked Glink account for ownerID (idempotent).
	DeleteAccountLink(ctx context.Context, ownerID string) error

	// GetEmailProof returns the stored verified email proof for ownerID, or (nil, nil) if none.
	GetEmailProof(ctx context.Context, ownerID string) (*EmailProofRecord, error)
	// UpsertEmailProof inserts or updates the stored verified email proof for rec.OwnerID.
	UpsertEmailProof(ctx context.Context, rec EmailProofRecord) error
	// DeleteEmailProof removes the stored email proof for ownerID (idempotent).
	DeleteEmailProof(ctx context.Context, ownerID string) error

	// ReserveUploadQuota atomically checks whether ownerID can upload bytes
	// within the rolling window without exceeding limitBytes. If allowed, records
	// the reservation and returns (true, newUsedBytes, nil); otherwise returns
	// (false, currentUsedBytes, nil).
	ReserveUploadQuota(ctx context.Context, ownerID string, bytes, limitBytes int64, window time.Duration, now time.Time) (allowed bool, usedBytes int64, err error)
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
