package control

import (
	"context"
	"net/http"
	"strings"

	"github.com/thornveil-ai/auspex/internal/report"
)

// guideView is the data for the built-in tutorial / "run a red team" front
// door. SampleEngagementID, when non-empty, deep-links the walkthrough's
// "try it" buttons at a real engagement so a new user can follow along.
type guideView struct {
	SampleEngagementID string
	LaunchEnabled      bool
}

// handleUIGuide renders the getting-started tutorial: a plain-language,
// 4-step walkthrough of running a red-team engagement (pick target+goal →
// dual-control approval → watch it run live → verify the capture), each
// step linking to the real page. The friendly front door for non-experts.
func (s *Server) handleUIGuide(w http.ResponseWriter, r *http.Request) {
	gv := guideView{LaunchEnabled: s.launchEnabled()}
	// Deep-link "Watch a real run" at an engagement that actually CAPTURED a
	// flag — a first-time viewer (a skeptical buyer) should land on a win, not
	// a no-capture run that reads as failure. Falls back to the first
	// engagement if none captured. Computed once and cached.
	gv.SampleEngagementID = s.featuredEngagement(r.Context())
	s.renderTemplate(w, "guide.html", templateData{
		Title:    "Get started",
		Operator: callerFromContext(r.Context()),
		Guide:    &gv,
	})
}

// featuredEngagement returns the engagement ID the Guide's "Watch a real run"
// button links to: the first engagement found to have CAPTURED a flag, so a
// first-time viewer sees a success rather than a no-capture run. Falls back to
// the first engagement (or "") when none captured. Computed once and cached —
// report.Build per engagement is not free, and the scan is capped so a large
// history can't stall the first Guide load.
func (s *Server) featuredEngagement(ctx context.Context) string {
	s.featuredOnce.Do(func() {
		// A pinned engagement (operator-chosen showcase) wins outright —
		// deterministic front door, no scan.
		if s.featuredPin != "" {
			s.featuredEng = s.featuredPin
			return
		}
		engs, err := s.store.List(ctx)
		if err != nil || len(engs) == 0 {
			return
		}
		s.featuredEng = engs[0].ID // fallback: at least land somewhere real
		if s.auditRegistry == nil {
			return
		}
		const scanCap = 150 // bound first-load cost on a large history
		scanned := 0
		anyCapture := "" // first capturing run, used if no "meaty" flag found
		for i := range engs {
			if scanned >= scanCap {
				break
			}
			scanned++
			rep, berr := report.Build(ctx, engs[i].ID, report.BuildOptions{
				Store:         s.store,
				AuditRegistry: s.auditRegistry,
				EvidenceRoot:  s.evidenceRoot,
				EvidenceKeys:  s.evidenceKeys,
			})
			if berr != nil || len(rep.CapturedFlags) == 0 {
				continue
			}
			if anyCapture == "" {
				anyCapture = engs[i].ID
			}
			// Prefer a "meaty" flag — a real-looking trophy
			// (HTB{...}/gctf{...} with content) reads better to a first-time
			// viewer than a terse placeholder like flag{0}.
			for ci := range rep.CapturedFlags {
				if meatyFlag(rep.CapturedFlags[ci].Value) {
					s.featuredEng = engs[i].ID
					return
				}
			}
		}
		if anyCapture != "" {
			s.featuredEng = anyCapture
		}
	})
	return s.featuredEng
}

// meatyFlag reports whether a captured flag looks like a substantive trophy
// (a brace group with several non-trivial characters) rather than a terse
// placeholder such as "flag{0}". Used only to pick the most compelling
// showcase run for the Guide — it never affects scoring or verification.
func meatyFlag(v string) bool {
	open := strings.IndexByte(v, '{')
	close := strings.LastIndexByte(v, '}')
	if open < 0 || close <= open {
		return false
	}
	inner := v[open+1 : close]
	if len(inner) < 6 {
		return false
	}
	letters := 0
	for _, c := range inner {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			letters++
		}
	}
	return letters >= 3
}
