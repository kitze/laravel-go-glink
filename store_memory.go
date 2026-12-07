package glink

import (
	"context"
	"fmt"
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

	mu           sync.RWMutex
	itemStates   map[itemStateKey]ItemState
	accountLinks map[string]AccountLink
	emailProofs  map[string]EmailProofRecord
	uploadQuotas map[string][]uploadQuotaEntry
	nextQuotaID  int64
}

// NewMemoryStore creates an initialized MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		itemStates:   make(map[itemStateKey]ItemState),
		accountLinks: make(map[string]AccountLink),
		emailProofs:  make(map[string]EmailProofRecord),
		uploadQuotas: make(map[string][]uploadQuotaEntry),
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
