package evidence

import (
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// MemoryKeyRegistry is an in-memory KeyRegistry suitable for
// tests, ephemeral CI runs, and demos. Keys are held in a sync-
// guarded map; nothing touches disk. Process exit drops every
// key.
//
// NOT FOR PRODUCTION. Production federal deployments require
// HSM/KMS-backed key custody. See docs/HSM-INTEGRATION.md for
// the planned v1 PKCS#11 / cloud-KMS implementations of this
// same interface.
//
// MemoryKeyRegistry exists to:
//
//   - prove the KeyRegistry interface is correctly factored
//     (a non-disk implementation slots in cleanly, no behavior
//     change required at call sites)
//   - let tests / CI run end-to-end encrypted-evidence flows
//     without writing key files anywhere
//   - serve as the reference implementation a v1 HSM-backed
//     registry can copy semantics from
type MemoryKeyRegistry struct {
	mu   sync.Mutex
	keys map[string][]byte
}

// NewMemoryKeyRegistry returns an empty in-memory registry.
func NewMemoryKeyRegistry() *MemoryKeyRegistry {
	return &MemoryKeyRegistry{keys: map[string][]byte{}}
}

// Generate creates a fresh key for engagementID. Idempotent: if a
// key already exists for the engagement, the existing reference
// is returned and the key is not rotated.
func (r *MemoryKeyRegistry) Generate(engagementID string) (string, error) {
	if err := validateEngagementID(engagementID); err != nil {
		return "", err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	ref := keyReference(engagementID)
	if _, ok := r.keys[ref]; ok {
		return ref, nil
	}
	key := make([]byte, keyBytes)
	if _, err := rand.Read(key); err != nil {
		return "", fmt.Errorf("generate key: %w", err)
	}
	r.keys[ref] = key
	return ref, nil
}

// Resolve returns the key bytes for ref.
func (r *MemoryKeyRegistry) Resolve(ref string) ([]byte, error) {
	if ref == "" {
		return nil, ErrUnknownReference
	}
	if !strings.HasSuffix(ref, ".hex") {
		return nil, fmt.Errorf("%w: %s", ErrUnknownReference, ref)
	}
	if strings.ContainsAny(ref, `/\`) {
		return nil, fmt.Errorf("%w: %s", ErrUnknownReference, ref)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	key, ok := r.keys[ref]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknownReference, ref)
	}
	out := make([]byte, len(key))
	copy(out, key)
	return out, nil
}

// Close releases all keys from memory by zeroing them. Subsequent
// Resolve calls return ErrUnknownReference. Generate calls after
// Close work but in a fresh registry.
func (r *MemoryKeyRegistry) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, key := range r.keys {
		for i := range key {
			key[i] = 0
		}
		delete(r.keys, k)
	}
}

// Confirm interface satisfaction at compile time.
var _ KeyRegistry = (*MemoryKeyRegistry)(nil)

// silence unused-import warnings if validateEngagementID later
// moves to a shared helper file.
var _ = errors.New
