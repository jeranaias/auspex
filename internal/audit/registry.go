package audit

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

// Registry resolves an audit Writer for a given engagement.
//
// The contract: a federal-fit deployment uses a separate audit chain per
// engagement, with a separate HMAC key per engagement, so that compromising
// one engagement's key cannot forge entries in another engagement's chain
// and so that evidence from one engagement cannot influence the verifier's
// decision about another. Older v0.x deployments used a single shared
// chain across engagements; SharedRegistry preserves that behavior for
// migration tooling and tests, but DiskRegistry is the production shape.
type Registry interface {
	// For returns the Writer associated with engagementID. Implementations
	// may lazily create the Writer and cache it across calls; subsequent
	// calls with the same engagementID return the same *Writer.
	For(engagementID string) (*Writer, error)

	// ChainPath returns the on-disk chain file for engagementID, ensuring
	// (in the disk-backed case) that the engagement has a Writer open so
	// the path is meaningful. Reporting code uses this to stream the
	// chain as JSONL after Verify confirms integrity.
	ChainPath(engagementID string) (string, error)

	// Verify walks and authenticates the engagement's chain. Implementations
	// must use the engagement's HMAC key without exposing it to the caller.
	// In shared-registry mode the same chain is returned regardless of id;
	// callers that care about per-engagement filtering must apply it
	// during streaming themselves.
	Verify(engagementID string) (VerifyResult, error)

	// Close releases all cached writers and zeroes any keys held in
	// memory. After Close, For returns ErrRegistryClosed.
	Close()
}

// ErrRegistryClosed is returned by For after Close.
var ErrRegistryClosed = errors.New("audit registry: closed")

// ErrInvalidEngagementID is returned when an engagement_id contains
// characters that would unsafely affect path resolution (slashes, dot
// segments, NUL). Engagement IDs are operator-supplied via the policy
// document; while we already validate at policy load, the registry
// re-checks on the path-construction edge to defend in depth.
var ErrInvalidEngagementID = errors.New("audit registry: invalid engagement_id")

// DiskRegistry resolves per-engagement Writers from a root directory and
// a key directory.
//
//	chain path = ChainRoot / engagementID / chain.jsonl
//	key path   = KeyDir    / engagementID + ".hex"
//
// On the first For() call for an engagement, DiskRegistry generates a
// 32-byte HMAC key (cryptographically random), writes it to disk with
// 0600 permissions, and creates a Writer. Subsequent calls reuse the
// cached Writer. If the key file already exists, it is read and the
// Writer attaches to the existing chain (recovering head/sequence from
// the chain itself per NewWriter).
//
// DiskRegistry is safe for concurrent use.
type DiskRegistry struct {
	// ChainRoot is the parent directory under which per-engagement
	// chain.jsonl files are stored. Required.
	ChainRoot string

	// KeyDir is the directory under which per-engagement HMAC keys are
	// stored as <id>.hex (hex-encoded SHA-256-block-sized random bytes).
	// Required.
	KeyDir string

	// KeyBytes is the per-engagement key length in bytes. Defaults to 32
	// (HMAC-SHA-256's natural key size).
	KeyBytes int

	mu      sync.Mutex
	cache   map[string]*Writer
	closed  bool
}

// NewDiskRegistry constructs a DiskRegistry rooted at chainRoot with keys
// stored under keyDir. Both directories are created with 0700 permissions
// if absent. Returns an error only on filesystem failure; missing
// directories are not themselves an error.
func NewDiskRegistry(chainRoot, keyDir string) (*DiskRegistry, error) {
	if chainRoot == "" {
		return nil, errors.New("audit registry: chainRoot required")
	}
	if keyDir == "" {
		return nil, errors.New("audit registry: keyDir required")
	}
	if err := os.MkdirAll(chainRoot, 0o700); err != nil {
		return nil, fmt.Errorf("create chain root: %w", err)
	}
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("create key dir: %w", err)
	}
	return &DiskRegistry{
		ChainRoot: chainRoot,
		KeyDir:    keyDir,
		KeyBytes:  32,
		cache:     map[string]*Writer{},
	}, nil
}

// For returns (or constructs) the Writer for engagementID.
func (r *DiskRegistry) For(engagementID string) (*Writer, error) {
	if err := validateEngagementID(engagementID); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, ErrRegistryClosed
	}
	if w, ok := r.cache[engagementID]; ok {
		return w, nil
	}

	chainPath := filepath.Join(r.ChainRoot, engagementID, "chain.jsonl")
	if err := os.MkdirAll(filepath.Dir(chainPath), 0o700); err != nil {
		return nil, fmt.Errorf("create engagement chain dir: %w", err)
	}

	key, err := r.loadOrCreateKey(engagementID)
	if err != nil {
		return nil, err
	}

	w, err := NewWriter(chainPath, key)
	if err != nil {
		return nil, fmt.Errorf("open writer for %s: %w", engagementID, err)
	}
	r.cache[engagementID] = w
	return w, nil
}

// ChainPath returns the chain file path for engagementID, opening the
// Writer (and thereby creating the chain directory + key) on first call.
// The file itself may not yet exist if no entries have been appended;
// callers should be prepared for os.IsNotExist on read.
func (r *DiskRegistry) ChainPath(engagementID string) (string, error) {
	if _, err := r.For(engagementID); err != nil {
		return "", err
	}
	return filepath.Join(r.ChainRoot, engagementID, "chain.jsonl"), nil
}

// Verify walks and authenticates the engagement's chain.
func (r *DiskRegistry) Verify(engagementID string) (VerifyResult, error) {
	if err := validateEngagementID(engagementID); err != nil {
		return VerifyResult{}, err
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return VerifyResult{}, ErrRegistryClosed
	}
	r.mu.Unlock()

	// Resolve the key without opening a Writer: chains may exist on disk
	// from a previous process that hasn't been opened in this one yet.
	key, err := r.loadKeyForVerify(engagementID)
	if err != nil {
		return VerifyResult{}, err
	}
	chainPath := filepath.Join(r.ChainRoot, engagementID, "chain.jsonl")
	return Verify(chainPath, key)
}

// loadKeyForVerify reads the engagement's key from disk if it exists.
// Verify is read-only — if no key has ever been generated for this
// engagement, return an error rather than silently creating one.
func (r *DiskRegistry) loadKeyForVerify(engagementID string) ([]byte, error) {
	path := r.keyPath(engagementID)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read key %s: %w", path, err)
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, fmt.Errorf("decode key %s: %w", path, err)
	}
	if len(key) < minHMACKeyBytes {
		return nil, fmt.Errorf("key %s shorter than %d bytes", path, minHMACKeyBytes)
	}
	return key, nil
}

// Close releases all cached writers and clears their keys.
func (r *DiskRegistry) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	for _, w := range r.cache {
		w.Close()
	}
	r.cache = nil
	r.closed = true
}

func (r *DiskRegistry) keyPath(engagementID string) string {
	return filepath.Join(r.KeyDir, engagementID+".hex")
}

func (r *DiskRegistry) loadOrCreateKey(engagementID string) ([]byte, error) {
	path := r.keyPath(engagementID)
	if data, err := os.ReadFile(path); err == nil {
		key, err := hex.DecodeString(strings.TrimSpace(string(data)))
		if err != nil {
			return nil, fmt.Errorf("decode key %s: %w", path, err)
		}
		if len(key) < minHMACKeyBytes {
			return nil, fmt.Errorf("key %s shorter than %d bytes", path, minHMACKeyBytes)
		}
		return key, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read key %s: %w", path, err)
	}

	keyBytes := r.KeyBytes
	if keyBytes <= 0 {
		keyBytes = 32
	}
	if keyBytes < minHMACKeyBytes {
		keyBytes = minHMACKeyBytes
	}
	key := make([]byte, keyBytes)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}
	if err := os.WriteFile(path, []byte(hex.EncodeToString(key)+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("write key %s: %w", path, err)
	}
	return key, nil
}

// SharedRegistry returns a Registry that always points at the same
// underlying Writer regardless of engagement_id. It exists for two
// reasons: (1) to preserve the v0.x behavior for tests and migration
// tooling that operates on a pre-split chain; (2) to allow trivial
// non-federal deployments to opt into a single chain on purpose by
// constructing one explicitly.
//
// Production deployments should not use SharedRegistry. policy.Lint
// emits a warning when AuditConfig templates lack {id} (PR 1.6).
type sharedRegistry struct {
	w   *Writer
	key []byte
}

// NewSharedRegistry wraps an existing Writer in a Registry that returns
// it for every engagement. The key is retained alongside the writer so
// that Verify can authenticate the chain without re-reading from disk.
func NewSharedRegistry(w *Writer) Registry {
	if w == nil {
		return &sharedRegistry{}
	}
	keyCopy := append([]byte(nil), w.key...)
	return &sharedRegistry{w: w, key: keyCopy}
}

func (r *sharedRegistry) For(engagementID string) (*Writer, error) {
	if r.w == nil {
		return nil, ErrRegistryClosed
	}
	return r.w, nil
}

func (r *sharedRegistry) ChainPath(engagementID string) (string, error) {
	if r.w == nil {
		return "", ErrRegistryClosed
	}
	return r.w.path, nil
}

func (r *sharedRegistry) Verify(engagementID string) (VerifyResult, error) {
	if r.w == nil {
		return VerifyResult{}, ErrRegistryClosed
	}
	return Verify(r.w.path, r.key)
}

func (r *sharedRegistry) Close() {
	if r.w != nil {
		r.w.Close()
		r.w = nil
	}
	for i := range r.key {
		r.key[i] = 0
	}
	r.key = nil
}

// validateEngagementID rejects engagement IDs that would unsafely affect
// path resolution. Allowed: ASCII letters, digits, '-', '_', '.'. We
// explicitly reject leading dot, "..", any path separator, and NUL.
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
