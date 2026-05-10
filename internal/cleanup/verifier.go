package cleanup

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// VerifierFunc is the signature of a cleanup-predicate verification
// function. It receives the record and returns nil when the
// artifact is confirmed gone (or sufficiently dead per the
// predicate's definition); a non-nil error means the cleanup is
// not yet complete and the engagement state machine should refuse
// close.
type VerifierFunc func(ctx context.Context, r *Record) error

// VerifierRegistry maps predicate names to their VerifierFunc
// implementations. The engagement state machine consults the
// registry on engagement_close to upgrade pending records to
// verified when their predicate confirms.
//
// Registry is safe for concurrent use.
type VerifierRegistry struct {
	mu        sync.RWMutex
	verifiers map[string]VerifierFunc
}

// NewVerifierRegistry returns an empty registry.
func NewVerifierRegistry() *VerifierRegistry {
	return &VerifierRegistry{verifiers: map[string]VerifierFunc{}}
}

// Register adds a verifier. Returns an error if predicate is empty
// or already registered.
func (r *VerifierRegistry) Register(predicate string, fn VerifierFunc) error {
	if predicate == "" {
		return errors.New("verifier registry: predicate name required")
	}
	if fn == nil {
		return errors.New("verifier registry: nil function")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.verifiers[predicate]; exists {
		return fmt.Errorf("verifier registry: predicate %q already registered", predicate)
	}
	r.verifiers[predicate] = fn
	return nil
}

// Lookup returns the verifier for predicate, or nil if absent.
func (r *VerifierRegistry) Lookup(predicate string) VerifierFunc {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.verifiers[predicate]
}

// Verify runs the registered verifier for r.VerificationPredicate.
// Returns nil if the predicate is not registered (caller decides
// whether to treat that as success or failure — for engagement
// close the safest is "success: no verifier means the record is
// resolved out-of-band by the operator marking it transferred").
func (r *VerifierRegistry) Verify(ctx context.Context, rec *Record) error {
	fn := r.Lookup(rec.VerificationPredicate)
	if fn == nil {
		return nil // unknown predicate is a no-op; operator handles
	}
	return fn(ctx, rec)
}

// RegisterImplantNoCallback registers VerifyImplantNoCallback under
// the implant_no_callback predicate name. Convenience wrapper for
// callers that want the standard wiring.
//
// `lister` is the SliverSessionLister used to enumerate live
// sessions; `window` overrides the default check-in window
// (DefaultActiveCheckinWindow when zero).
func (r *VerifierRegistry) RegisterImplantNoCallback(lister SliverSessionLister, window time.Duration) error {
	return r.Register(ImplantNoCallbackPredicate, func(ctx context.Context, rec *Record) error {
		return VerifyImplantNoCallback(ctx, lister, rec.ScopeHandle, window)
	})
}
