package control

import (
	"context"
	"time"

	"github.com/thornveil-ai/auspex/internal/audit"
	"github.com/thornveil-ai/auspex/internal/engagement"
)

// RunAnchorLoop drives the periodic RFC 3161 TSA anchoring of every
// active engagement's audit chain. v0.6 Phase 2 Federal Edition: this
// is what makes the chain LEGALLY DEFENSIBLE in dispute -- a verifier
// can establish that no entries existed before each anchor stamp
// without TSA complicity, even if the HMAC key is later compromised.
//
// Operator-facing flag: --tsa-url on auspex-control serve. When set,
// the control plane spawns this goroutine on startup and tears it
// down on graceful shutdown (ctx cancel).
//
// Mechanism per tick (every s.tsaAnchorInterval):
//  1. List active engagements from the store
//  2. For each, get the per-engagement audit Writer from the registry
//  3. Call Writer.Anchor(s.tsa) -- which signs the current chain head
//     and appends a tsa_anchor entry chained to the prior head
//  4. Log a single auspex/anchor line per stamp for operator visibility
//
// Errors are logged + skipped (one engagement's TSA hiccup does not
// stop anchoring for the rest). Federal-defensible: every anchor
// attempt is observable in the operator log; chain entries themselves
// are still HMAC-chained regardless of TSA reachability.
//
// Caller pattern (in cmd/auspex-control/main.go):
//
//	if tsaURL := flag.Lookup("tsa-url").Value.String(); tsaURL != "" {
//	    cfg.TSA = &audit.HTTPTSA{URL: tsaURL}
//	}
//	srv, _ := control.New(cfg)
//	if cfg.TSA != nil {
//	    go srv.RunAnchorLoop(ctx) // ctx scoped to server lifetime
//	}
func (s *Server) RunAnchorLoop(ctx context.Context) {
	if s.tsa == nil {
		s.logger.Printf("anchor: TSA not configured; auto-anchoring disabled")
		return
	}
	interval := s.tsaAnchorInterval
	if interval <= 0 {
		interval = 60 * time.Second
	}
	s.anchorWG.Add(1)
	defer s.anchorWG.Done()

	s.logger.Printf("anchor: starting auto-anchor loop, tsa=%s interval=%s",
		s.tsa.Issuer(), interval)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			s.logger.Printf("anchor: stopping (context cancelled)")
			return
		case <-s.anchorStop:
			s.logger.Printf("anchor: stopping (explicit stop)")
			return
		case <-ticker.C:
			s.anchorActiveEngagements(ctx)
		}
	}
}

// StopAnchorLoop signals the auto-anchor goroutine to terminate and
// waits for it to drain. Safe to call multiple times.
func (s *Server) StopAnchorLoop() {
	// closed-channel safety: guard with a one-shot close.
	defer func() {
		_ = recover() // already-closed channel is fine
	}()
	close(s.anchorStop)
	s.anchorWG.Wait()
}

// anchorActiveEngagements iterates the active engagement set and
// anchors each one's chain head. Per-engagement errors are logged
// but never abort the loop -- the auspex audit chain is independent
// per engagement and one TSA failure must not block others.
func (s *Server) anchorActiveEngagements(ctx context.Context) {
	engs, err := s.store.List(ctx)
	if err != nil {
		s.logger.Printf("anchor: list engagements: %v", err)
		return
	}
	for _, eng := range engs {
		if eng.State != engagement.StateActive &&
			eng.State != engagement.StateAmendmentPending {
			continue
		}
		s.anchorOneEngagement(eng.ID)
	}
}

// anchorOneEngagement stamps one engagement's chain head. Returns
// without logging on a quiet no-op (empty chain). Logs an
// auspex/anchor success or failure line on every attempt.
func (s *Server) anchorOneEngagement(engagementID string) {
	writer, err := s.auditRegistry.For(engagementID)
	if err != nil {
		s.logger.Printf("anchor: writer for %s: %v", engagementID, err)
		return
	}
	entry, err := writer.Anchor(s.tsa)
	if err != nil {
		// Distinguish "empty chain, nothing to anchor" from real errors.
		if err == audit.ErrTSANotConfigured {
			return // shouldn't happen here; guard anyway
		}
		// Empty-chain case: writer returns "cannot anchor empty chain"
		// for engagements that haven't yet recorded anything. Quiet
		// log at debug level (single log line, no spam).
		s.logger.Printf("anchor: %s: %v", engagementID, err)
		return
	}
	s.logger.Printf("auspex/anchor engagement=%s sequence=%d head=%s issuer=%s",
		engagementID, entry.Sequence,
		entry.Detail["head_digest"], entry.Detail["tsa_issuer"])
}
