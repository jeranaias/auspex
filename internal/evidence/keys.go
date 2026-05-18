// Package evidence implements the evidence-bundle integrity layer:
// per-engagement encryption keys (this file) and, in PR 2.1, AES-GCM
// encryption of evidence at rest.
//
// The key lifecycle is deliberately simple in v0.x: generate on
// engagement creation, persist a reference on the engagement record,
// resolve to bytes when reading or writing evidence. The resolver
// abstraction (KeyRegistry) is what swaps to a HSM/KMS in v1.
package evidence

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// KeyRegistry resolves per-engagement evidence-bundle encryption keys.
//
// Generate is the keygen-on-engagement-create entry point: it creates
// a fresh key for engagementID, persists it, and returns a stable
// reference (a path, URL, or vault key name) suitable for storing on
// the engagement record. Resolve takes a reference and returns the
// raw key bytes for the encryption code path.
//
// References are opaque to the engagement store; the resolver is the
// only component that interprets them.
type KeyRegistry interface {
	// Generate creates a fresh key for engagementID and returns a
	// reference that resolves back to it. Idempotent: if a key already
	// exists for the engagement, Generate returns the existing reference.
	Generate(engagementID string) (string, error)

	// Resolve translates a stored reference back to raw key bytes.
	Resolve(ref string) ([]byte, error)
}

// Errors returned by registry operations.
var (
	ErrInvalidEngagementID = errors.New("evidence key: invalid engagement_id")
	ErrUnknownReference    = errors.New("evidence key: unknown reference")
)

// AES-256-GCM key size; v0.x uses 32 bytes for forward compatibility
// with PR 2.1's cipher choice.
const keyBytes = 32

// DiskKeyRegistry stores per-engagement evidence keys as <id>.hex
// files under KeyDir, mirroring the audit-key layout. The reference
// stored on the engagement record is the relative filename so the
// resolver isn't tied to a particular host's filesystem layout.
type DiskKeyRegistry struct {
	// KeyDir is the parent directory under which per-engagement keys
	// live as <engagement_id>.hex.
	KeyDir string

	mu sync.Mutex
}

// NewDiskKeyRegistry creates KeyDir if absent and returns a registry
// rooted there. Permissions are 0700 to match the audit-key directory.
func NewDiskKeyRegistry(keyDir string) (*DiskKeyRegistry, error) {
	if keyDir == "" {
		return nil, errors.New("evidence key registry: keyDir required")
	}
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("create evidence-key dir: %w", err)
	}
	return &DiskKeyRegistry{KeyDir: keyDir}, nil
}

// Generate creates a fresh key for engagementID and returns its
// reference. If a key file already exists, the existing reference is
// returned and the file is not rewritten — this means engagement
// recreation in tests stays deterministic and a server restart never
// rotates keys silently.
func (r *DiskKeyRegistry) Generate(engagementID string) (string, error) {
	if err := validateEngagementID(engagementID); err != nil {
		return "", err
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	ref := keyReference(engagementID)
	path := filepath.Join(r.KeyDir, ref)
	if _, err := os.Stat(path); err == nil {
		return ref, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("stat %s: %w", path, err)
	}

	key := make([]byte, keyBytes)
	if _, err := rand.Read(key); err != nil {
		return "", fmt.Errorf("generate key: %w", err)
	}
	if err := os.WriteFile(path, []byte(hex.EncodeToString(key)+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("write %s: %w", path, err)
	}
	return ref, nil
}

// Resolve reads the key bytes for ref. ref must be the same shape
// produced by Generate (an engagement-id-derived filename); references
// from other backends are rejected.
func (r *DiskKeyRegistry) Resolve(ref string) ([]byte, error) {
	if ref == "" {
		return nil, ErrUnknownReference
	}
	if !strings.HasSuffix(ref, ".hex") {
		return nil, fmt.Errorf("%w: %s", ErrUnknownReference, ref)
	}
	// Reject any reference containing a separator (defense in depth:
	// references should be flat filenames, not paths).
	if strings.ContainsAny(ref, `/\`) {
		return nil, fmt.Errorf("%w: %s", ErrUnknownReference, ref)
	}
	path := filepath.Join(r.KeyDir, ref)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read evidence key %s: %w", ref, err)
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, fmt.Errorf("decode evidence key %s: %w", ref, err)
	}
	if len(key) != keyBytes {
		return nil, fmt.Errorf("evidence key %s wrong length: got %d, want %d",
			ref, len(key), keyBytes)
	}
	return key, nil
}

// keyReference is the canonical reference for an engagement under a
// DiskKeyRegistry: a flat filename that resolves under KeyDir.
func keyReference(engagementID string) string {
	return engagementID + ".hex"
}

// generateKeyBytes mints a fresh hex-encoded 32-byte key. Centralized
// here so DiskKeyRegistry and AzureKVRegistry (and any future backend)
// agree on the wire shape: 64 lowercase hex chars + a trailing newline.
// Returns the hex string (not the raw bytes) so it's safe to pass to a
// vault SetSecret without thinking about base64 vs hex encoding policy.
func generateKeyBytes() (string, error) {
	key := make([]byte, keyBytes)
	if _, err := rand.Read(key); err != nil {
		return "", fmt.Errorf("rand.Read: %w", err)
	}
	return hex.EncodeToString(key), nil
}

// decodeHexKey parses the canonical hex key shape and validates length.
// Trims surrounding whitespace + newline so values coming back from a
// vault or a disk file pass through the same parse path.
func decodeHexKey(hexKey string) ([]byte, error) {
	raw := strings.TrimSpace(hexKey)
	key, err := hex.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("hex decode: %w", err)
	}
	if len(key) != keyBytes {
		return nil, fmt.Errorf("key wrong length: got %d, want %d", len(key), keyBytes)
	}
	return key, nil
}

// validateEngagementID matches the audit-registry rules: ASCII letters,
// digits, '-', '_', '.'; no dot segments, no path separators, no NUL.
// Centralized here to avoid an import cycle with internal/audit.
func validateEngagementID(id string) error {
	if id == "" {
		return fmt.Errorf("%w: empty", ErrInvalidEngagementID)
	}
	if id == "." || id == ".." {
		return fmt.Errorf("%w: dot segment", ErrInvalidEngagementID)
	}
	if strings.HasPrefix(id, ".") {
		return fmt.Errorf("%w: leading dot", ErrInvalidEngagementID)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'A' && c <= 'Z':
		case c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9':
		case c == '-' || c == '_' || c == '.':
		default:
			return fmt.Errorf("%w: char %q at position %d", ErrInvalidEngagementID, c, i)
		}
	}
	return nil
}
