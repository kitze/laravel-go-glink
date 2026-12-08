package glink

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
)

type itemStateKey struct {
	ownerID string
	kind    string
	itemID  string
}

type uploadQuotaEntry struct {
	id        int64
	bytes     int64
	createdAt time.Time
}

// MemoryStore is a thread-safe in-memory Store implementation suitable for
// tests, local development, and single-instance prototypes.
type MemoryStore struct {
	// Now optionally overrides the clock used for email proof expiry checks.
	Now func() time.Time

	mu                 sync.RWMutex
	itemStates         map[itemStateKey]ItemState
	accountLinks       map[string]AccountLink
	emailProofs        map[string]EmailProofRecord
	uploadQuotas       map[string][]uploadQuotaEntry
	desktopSessions    map[string]DesktopSession    // keyed by tokenHash
	desktopOAuthStates map[string]DesktopOAuthState // keyed by stateHash
	desktopOAuthByPoll map[string]string            // pollTokenHash -> stateHash
	nextQuotaID        int64
}

// NewMemoryStore creates an initialized MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		itemStates:         make(map[itemStateKey]ItemState),
		accountLinks:       make(map[string]AccountLink),
		emailProofs:        make(map[string]EmailProofRecord),
		uploadQuotas:       make(map[string][]uploadQuotaEntry),
		desktopSessions:    make(map[string]DesktopSession),
		desktopOAuthStates: make(map[string]DesktopOAuthState),
		desktopOAuthByPoll: make(map[string]string),
	}
}

func (m *MemoryStore) now() time.Time {
	if m.Now != nil {
		return m.Now().UTC()
	}
	return time.Now().UTC()
}

func (m *MemoryStore) GetItemStates(_ context.Context, ownerID, kind string, itemIDs []string) (map[string]ItemState, error) {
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

	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, id := range ids {
		if st, ok := m.itemStates[itemStateKey{ownerID: ownerID, kind: kind, itemID: id}]; ok {
			out[id] = ItemState{
				OwnerID:   st.OwnerID,
				Kind:      st.Kind,
				ItemID:    st.ItemID,
				SeenAt:    cloneTimePtr(st.SeenAt),
				ReadAt:    cloneTimePtr(st.ReadAt),
				UpdatedAt: st.UpdatedAt,
			}
		}
	}
	return out, nil
}

func (m *MemoryStore) MarkSeen(_ context.Context, ownerID, kind string, itemIDs []string, at time.Time) (int, error) {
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

	m.mu.Lock()
	defer m.mu.Unlock()
	for _, id := range ids {
		key := itemStateKey{ownerID: ownerID, kind: kind, itemID: id}
		st, ok := m.itemStates[key]
		if !ok {
			st = ItemState{OwnerID: ownerID, Kind: kind, ItemID: id}
		}
		if st.SeenAt == nil {
			st.SeenAt = cloneTimePtr(&ts)
		}
		st.UpdatedAt = ts
		m.itemStates[key] = st
	}
	return len(ids), nil
}

func (m *MemoryStore) MarkRead(_ context.Context, ownerID, kind string, itemIDs []string, at time.Time) (int, error) {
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

	m.mu.Lock()
	defer m.mu.Unlock()
	for _, id := range ids {
		key := itemStateKey{ownerID: ownerID, kind: kind, itemID: id}
		st, ok := m.itemStates[key]
		if !ok {
			st = ItemState{OwnerID: ownerID, Kind: kind, ItemID: id}
		}
		if st.SeenAt == nil {
			st.SeenAt = cloneTimePtr(&ts)
		}
		st.ReadAt = cloneTimePtr(&ts)
		st.UpdatedAt = ts
		m.itemStates[key] = st
	}
	return len(ids), nil
}

func (m *MemoryStore) MarkUnread(_ context.Context, ownerID, kind string, itemIDs []string, at time.Time) (int, error) {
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

	m.mu.Lock()
	defer m.mu.Unlock()
	updated := 0
	for _, id := range ids {
		key := itemStateKey{ownerID: ownerID, kind: kind, itemID: id}
		st, ok := m.itemStates[key]
		if !ok {
			continue
		}
		if st.ReadAt != nil {
			st.ReadAt = nil
			st.UpdatedAt = ts
			m.itemStates[key] = st
			updated++
		}
	}
	return updated, nil
}

func (m *MemoryStore) GetAccountLink(_ context.Context, ownerID string) (*AccountLink, error) {
	if err := validateOwnerID(ownerID); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	link, ok := m.accountLinks[ownerID]
	if !ok {
		return nil, nil
	}
	cp := link
	return &cp, nil
}

func (m *MemoryStore) UpsertAccountLink(_ context.Context, link AccountLink) error {
	if err := validateOwnerID(link.OwnerID); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.accountLinks[link.OwnerID]; ok && link.LinkedAt.IsZero() {
		link.LinkedAt = existing.LinkedAt
	}
	if link.LinkedAt.IsZero() {
		link.LinkedAt = m.now()
	}
	if link.UpdatedAt.IsZero() {
		link.UpdatedAt = m.now()
	}
	m.accountLinks[link.OwnerID] = link
	return nil
}

func (m *MemoryStore) DeleteAccountLink(_ context.Context, ownerID string) error {
	if err := validateOwnerID(ownerID); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.accountLinks, ownerID)
	return nil
}

func (m *MemoryStore) GetEmailProof(_ context.Context, ownerID string) (*EmailProofRecord, error) {
	if err := validateOwnerID(ownerID); err != nil {
		return nil, err
	}
	now := m.now()
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.emailProofs[ownerID]
	if !ok || !rec.ExpiresAt.After(now) {
		return nil, nil
	}
	cp := rec
	return &cp, nil
}

func (m *MemoryStore) UpsertEmailProof(_ context.Context, rec EmailProofRecord) error {
	if err := validateOwnerID(rec.OwnerID); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = m.now()
	}
	m.emailProofs[rec.OwnerID] = rec
	return nil
}

func (m *MemoryStore) DeleteEmailProof(_ context.Context, ownerID string) error {
	if err := validateOwnerID(ownerID); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.emailProofs, ownerID)
	return nil
}

func (m *MemoryStore) ReserveUploadQuota(_ context.Context, ownerID string, bytes, limitBytes int64, window time.Duration, now time.Time) (bool, int64, int64, error) {
	if err := validateOwnerID(ownerID); err != nil {
		return false, 0, 0, err
	}
	if bytes < 0 || limitBytes < 0 {
		return false, 0, 0, fmt.Errorf("glink: invalid upload quota parameters")
	}
	ts := now.UTC()
	cutoff := ts.Add(-window)

	m.mu.Lock()
	defer m.mu.Unlock()

	entries := m.uploadQuotas[ownerID]
	kept := entries[:0]
	var used int64
	for _, e := range entries {
		if !e.createdAt.Before(cutoff) {
			kept = append(kept, e)
			used += e.bytes
		}
	}
	if used+bytes > limitBytes {
		m.uploadQuotas[ownerID] = kept
		return false, used, 0, nil
	}
	m.nextQuotaID++
	resID := m.nextQuotaID
	kept = append(kept, uploadQuotaEntry{id: resID, bytes: bytes, createdAt: ts})
	m.uploadQuotas[ownerID] = kept
	return true, used + bytes, resID, nil
}

func (m *MemoryStore) ReleaseUploadQuota(_ context.Context, ownerID string, reservationID int64) error {
	if err := validateOwnerID(ownerID); err != nil {
		return err
	}
	if reservationID <= 0 {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	entries := m.uploadQuotas[ownerID]
	if len(entries) == 0 {
		return nil
	}
	kept := entries[:0]
	for _, e := range entries {
		if e.id != reservationID {
			kept = append(kept, e)
		}
	}
	if len(kept) == 0 {
		delete(m.uploadQuotas, ownerID)
	} else {
		m.uploadQuotas[ownerID] = kept
	}
	return nil
}

func cloneDesktopSession(s DesktopSession) DesktopSession {
	s.ProofExpiresAt = cloneTimePtr(s.ProofExpiresAt)
	s.RevokedAt = cloneTimePtr(s.RevokedAt)
	s.ExpiresAt = s.ExpiresAt.UTC()
	if !s.AbsoluteExpiresAt.IsZero() {
		s.AbsoluteExpiresAt = s.AbsoluteExpiresAt.UTC()
	}
	s.CreatedAt = s.CreatedAt.UTC()
	s.UpdatedAt = s.UpdatedAt.UTC()
	return s
}

func cloneDesktopOAuthState(s DesktopOAuthState) DesktopOAuthState {
	s.ExpiresAt = s.ExpiresAt.UTC()
	s.ConsumedAt = cloneTimePtr(s.ConsumedAt)
	s.DeliveredAt = cloneTimePtr(s.DeliveredAt)
	s.CreatedAt = s.CreatedAt.UTC()
	return s
}

func (m *MemoryStore) CreateDesktopSession(_ context.Context, sess DesktopSession) error {
	if err := validateOwnerID(sess.OwnerID); err != nil {
		return err
	}
	if strings.TrimSpace(sess.ID) == "" || strings.TrimSpace(sess.TokenHash) == "" || strings.TrimSpace(sess.Email) == "" {
		return fmt.Errorf("glink: invalid desktop session")
	}
	now := m.now()
	if sess.CreatedAt.IsZero() {
		sess.CreatedAt = now
	}
	if sess.UpdatedAt.IsZero() {
		sess.UpdatedAt = now
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.desktopSessions[sess.TokenHash]; exists {
		return fmt.Errorf("glink: duplicate desktop session token hash")
	}
	m.desktopSessions[sess.TokenHash] = cloneDesktopSession(sess)
	return nil
}

func (m *MemoryStore) GetDesktopSessionByTokenHash(_ context.Context, tokenHash string) (*DesktopSession, error) {
	if strings.TrimSpace(tokenHash) == "" {
		return nil, nil
	}
	now := m.now()
	m.mu.RLock()
	defer m.mu.RUnlock()
	sess, ok := m.desktopSessions[tokenHash]
	if !ok || sess.RevokedAt != nil || !sess.ExpiresAt.After(now) || (!sess.AbsoluteExpiresAt.IsZero() && !sess.AbsoluteExpiresAt.After(now)) {
		return nil, nil
	}
	cp := cloneDesktopSession(sess)
	return &cp, nil
}

func (m *MemoryStore) TouchDesktopSession(_ context.Context, tokenHash string, newExpiresAt, now time.Time) error {
	if strings.TrimSpace(tokenHash) == "" {
		return nil
	}
	ts := now.UTC()
	exp := newExpiresAt.UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.desktopSessions[tokenHash]
	if !ok || sess.RevokedAt != nil || !sess.ExpiresAt.After(ts) || (!sess.AbsoluteExpiresAt.IsZero() && !sess.AbsoluteExpiresAt.After(ts)) {
		return nil
	}
	if !sess.AbsoluteExpiresAt.IsZero() && exp.After(sess.AbsoluteExpiresAt) {
		exp = sess.AbsoluteExpiresAt
	}
	sess.ExpiresAt = exp
	sess.UpdatedAt = ts
	m.desktopSessions[tokenHash] = sess
	return nil
}

func (m *MemoryStore) RevokeDesktopSessionByTokenHash(_ context.Context, tokenHash string, revokedAt time.Time) error {
	if strings.TrimSpace(tokenHash) == "" {
		return nil
	}
	ts := revokedAt.UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.desktopSessions[tokenHash]
	if !ok {
		return nil
	}
	if sess.RevokedAt == nil {
		sess.RevokedAt = cloneTimePtr(&ts)
	}
	sess.UpdatedAt = ts
	m.desktopSessions[tokenHash] = sess
	return nil
}

func (m *MemoryStore) CreateDesktopOAuthState(_ context.Context, st DesktopOAuthState) error {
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
	if st.CreatedAt.IsZero() {
		st.CreatedAt = m.now()
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.desktopOAuthStates[st.StateHash]; exists {
		return fmt.Errorf("glink: duplicate desktop oauth state hash")
	}
	if _, exists := m.desktopOAuthByPoll[st.PollTokenHash]; exists {
		return fmt.Errorf("glink: duplicate desktop oauth poll token hash")
	}
	m.desktopOAuthStates[st.StateHash] = cloneDesktopOAuthState(st)
	m.desktopOAuthByPoll[st.PollTokenHash] = st.StateHash
	return nil
}

func (m *MemoryStore) ConsumeDesktopOAuthStateByStateHash(_ context.Context, stateHash string, now time.Time) (*DesktopOAuthState, error) {
	if strings.TrimSpace(stateHash) == "" {
		return nil, nil
	}
	ts := now.UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.desktopOAuthStates[stateHash]
	if !ok || st.ConsumedAt != nil || !st.ExpiresAt.After(ts) {
		return nil, nil
	}
	st.ConsumedAt = cloneTimePtr(&ts)
	m.desktopOAuthStates[stateHash] = st
	cp := cloneDesktopOAuthState(st)
	return &cp, nil
}

func (m *MemoryStore) CompleteDesktopOAuthState(_ context.Context, stateHash, status, errorMsg string) error {
	if strings.TrimSpace(stateHash) == "" {
		return fmt.Errorf("glink: state hash is required")
	}
	if !isTerminalDesktopOAuthStatus(status) {
		return fmt.Errorf("glink: invalid terminal desktop oauth status %q", status)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.desktopOAuthStates[stateHash]
	if !ok || st.Status != DesktopOAuthStatusPending {
		return ErrNotPending
	}
	st.Status = status
	st.ErrorMsg = errorMsg
	m.desktopOAuthStates[stateHash] = st
	return nil
}

func (m *MemoryStore) PollDesktopOAuthState(_ context.Context, pollTokenHash, ownerID string, now time.Time) (*DesktopOAuthState, error) {
	if err := validateOwnerID(ownerID); err != nil {
		return nil, err
	}
	if strings.TrimSpace(pollTokenHash) == "" {
		return nil, nil
	}
	ts := now.UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	stateHash, ok := m.desktopOAuthByPoll[pollTokenHash]
	if !ok {
		return nil, nil
	}
	st, ok := m.desktopOAuthStates[stateHash]
	if !ok || !ConstantTimeEqual(st.OwnerID, ownerID) || st.DeliveredAt != nil || !st.ExpiresAt.After(ts) {
		return nil, nil
	}
	if isTerminalDesktopOAuthStatus(st.Status) {
		st.DeliveredAt = cloneTimePtr(&ts)
		m.desktopOAuthStates[stateHash] = st
	}
	cp := cloneDesktopOAuthState(st)
	return &cp, nil
}
