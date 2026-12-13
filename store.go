package glink

import (
	"context"
	"errors"
	"slices"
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
	// ErrNotPending is returned by CompleteDesktopOAuthState when the desktop
	// OAuth state row does not exist or is no longer in "pending" status.
	ErrNotPending = errors.New("glink: desktop oauth state is not pending")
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

// DesktopSession stores an opaque Bearer desktop session minted after
// confirming a 6-digit email OTP code via POST /desktop/auth/confirm.
type DesktopSession struct {
	ID                string
	TokenHash         string
	OwnerID           string
	Email             string
	DeviceName        string
	EmailProofEnc     string
	ProofExpiresAt    *time.Time
	ExpiresAt         time.Time
	AbsoluteExpiresAt time.Time
	RevokedAt         *time.Time
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// DesktopOAuthState tracks an RFC 8252 system-browser desktop OAuth PKCE flow
// across POST /desktop/oauth/start, GET /account/callback, and GET /desktop/oauth/poll.
type DesktopOAuthState struct {
	StateHash       string
	PollTokenHash   string
	OwnerID         string
	CodeVerifierEnc string
	RedirectURI     string
	DeepLinkURL     string
	Status          string
	ErrorMsg        string
	ExpiresAt       time.Time
	ConsumedAt      *time.Time
	DeliveredAt     *time.Time
	CreatedAt       time.Time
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

	// CreateDesktopSession inserts a newly minted desktop OTP session.
	CreateDesktopSession(ctx context.Context, sess DesktopSession) error
	// GetDesktopSessionByTokenHash returns the active (unrevoked, unexpired)
	// desktop session matching tokenHash, or (nil, nil) if none exists.
	GetDesktopSessionByTokenHash(ctx context.Context, tokenHash string) (*DesktopSession, error)
	// TouchDesktopSession extends a non-revoked, unexpired desktop session's
	// sliding expiration timestamp.
	TouchDesktopSession(ctx context.Context, tokenHash string, newExpiresAt, now time.Time) error
	// RevokeDesktopSessionByTokenHash revokes the desktop session matching
	// tokenHash (idempotent).
	RevokeDesktopSessionByTokenHash(ctx context.Context, tokenHash string, revokedAt time.Time) error

	// CreateDesktopOAuthState inserts a pending RFC 8252 desktop OAuth flow row.
	CreateDesktopOAuthState(ctx context.Context, st DesktopOAuthState) error
	// ConsumeDesktopOAuthStateByStateHash atomically consumes (single-use) an
	// unconsumed, unexpired desktop OAuth state row matching stateHash.
	// Returns (nil, nil) if missing, already consumed, or expired.
	ConsumeDesktopOAuthStateByStateHash(ctx context.Context, stateHash string, now time.Time) (*DesktopOAuthState, error)
	// CompleteDesktopOAuthState atomically transitions a pending desktop OAuth
	// state row to a terminal status ("completed" or "failed") with an optional
	// error message. Returns ErrNotPending if the row is missing or already terminal.
	CompleteDesktopOAuthState(ctx context.Context, stateHash, status, errorMsg string) error
	// PollDesktopOAuthState looks up an unexpired, undelivered desktop OAuth state
	// matching pollTokenHash AND ownerID. When the row is in a terminal status
	// ("completed" or "failed"), it atomically marks delivered_at = now so the
	// terminal poll token cannot be replayed.
	PollDesktopOAuthState(ctx context.Context, pollTokenHash, ownerID string, now time.Time) (*DesktopOAuthState, error)
}

// DesktopOAuthAtomicStore is an optional extension interface implemented by
// MemoryStore and PostgresStore to execute desktop OAuth account-link +
// completion and terminal poll + account lookup atomically in one lock or SQL
// transaction.
type DesktopOAuthAtomicStore interface {
	// CompleteDesktopOAuthWithAccountLink atomically persists link and transitions
	// the pending desktop OAuth state row to "completed". Returns ErrNotPending
	// without modifying account links if the state row is missing or not pending.
	CompleteDesktopOAuthWithAccountLink(ctx context.Context, stateHash string, link AccountLink) error
	// PollDesktopOAuthStateWithAccount atomically loads the unexpired, undelivered
	// desktop OAuth state and (when status == "completed") the linked account,
	// marking delivered_at = now only after all required reads succeed.
	PollDesktopOAuthStateWithAccount(ctx context.Context, pollTokenHash, ownerID string, now time.Time) (*DesktopOAuthState, *AccountLink, error)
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
	out := dedupeNonEmptyIDs(ids)
	slices.Sort(out)
	return out, nil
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

func isValidDesktopOAuthStatus(status string) bool {
	return status == DesktopOAuthStatusPending || status == DesktopOAuthStatusCompleted || status == DesktopOAuthStatusFailed
}

func isTerminalDesktopOAuthStatus(status string) bool {
	return status == DesktopOAuthStatusCompleted || status == DesktopOAuthStatusFailed
}

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	cp := t.UTC()
	return &cp
}
