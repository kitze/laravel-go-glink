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
	bytes     int64
	createdAt time.Time
}

// MemoryStore is a thread-safe in-memory Store implementation suitable for
// tests, local development, and single-instance prototypes.
type MemoryStore struct {
	mu           sync.RWMutex
	itemStates   map[itemStateKey]ItemState
	accountLinks map[string]AccountLink
	emailProofs  map[string]EmailProofRecord
	uploadQuotas map[string][]uploadQuotaEntry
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

func (m *MemoryStore) GetItemStates(_ context.Context, ownerID, kind string, itemIDs []string) (map[string]ItemState, error) {
	if !isValidItemKind(kind) {
		return nil, fmt.Errorf("glink: invalid item kind %q", kind)
	}
	ids := dedupeNonEmptyIDs(itemIDs)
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
	if !isValidItemKind(kind) {
		return 0, fmt.Errorf("glink: invalid item kind %q", kind)
	}
	ids := dedupeNonEmptyIDs(itemIDs)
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
		st.SeenAt = cloneTimePtr(&ts)
		st.UpdatedAt = ts
		m.itemStates[key] = st
	}
	return len(ids), nil
}

func (m *MemoryStore) MarkRead(_ context.Context, ownerID, kind string, itemIDs []string, at time.Time) (int, error) {
	if !isValidItemKind(kind) {
		return 0, fmt.Errorf("glink: invalid item kind %q", kind)
	}
	ids := dedupeNonEmptyIDs(itemIDs)
	if len(ids) == 0 {
		return 0, nil
	}
	ts := at.UTC()

	m.mu.Lock()
	defer m.mu.Unlock()
	for _, id := range ids {
		key := itemStateKey{ownerID: ownerID, kind: kind, itemID: id}
		st := ItemState{
			OwnerID:   ownerID,
			Kind:      kind,
			ItemID:    id,
			SeenAt:    cloneTimePtr(&ts),
			ReadAt:    cloneTimePtr(&ts),
			UpdatedAt: ts,
		}
		m.itemStates[key] = st
	}
	return len(ids), nil
}

func (m *MemoryStore) MarkUnread(_ context.Context, ownerID, kind string, itemIDs []string, at time.Time) (int, error) {
	if !isValidItemKind(kind) {
		return 0, fmt.Errorf("glink: invalid item kind %q", kind)
	}
	ids := dedupeNonEmptyIDs(itemIDs)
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
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.accountLinks[link.OwnerID]; ok && link.LinkedAt.IsZero() {
		link.LinkedAt = existing.LinkedAt
	}
	if link.LinkedAt.IsZero() {
		link.LinkedAt = time.Now().UTC()
	}
	if link.UpdatedAt.IsZero() {
		link.UpdatedAt = time.Now().UTC()
	}
	m.accountLinks[link.OwnerID] = link
	return nil
}

func (m *MemoryStore) DeleteAccountLink(_ context.Context, ownerID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.accountLinks, ownerID)
	return nil
}

func (m *MemoryStore) GetEmailProof(_ context.Context, ownerID string) (*EmailProofRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.emailProofs[ownerID]
	if !ok {
		return nil, nil
	}
	cp := rec
	return &cp, nil
}

func (m *MemoryStore) UpsertEmailProof(_ context.Context, rec EmailProofRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = time.Now().UTC()
	}
	m.emailProofs[rec.OwnerID] = rec
	return nil
}

func (m *MemoryStore) DeleteEmailProof(_ context.Context, ownerID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.emailProofs, ownerID)
	return nil
}

func (m *MemoryStore) ReserveUploadQuota(_ context.Context, ownerID string, bytes, limitBytes int64, window time.Duration, now time.Time) (bool, int64, error) {
	if bytes < 0 || limitBytes < 0 {
		return false, 0, fmt.Errorf("glink: invalid upload quota parameters")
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
		return false, used, nil
	}
	kept = append(kept, uploadQuotaEntry{bytes: bytes, createdAt: ts})
	m.uploadQuotas[ownerID] = kept
	return true, used + bytes, nil
}
