package control

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/thornveil-ai/auspex/internal/launchstore"
)

// launch_handlers.go serves the dual-control launch console: an operator
// requests that an already-created engagement be RUN; two distinct
// approvers must sign off (commitment receipts bound to engagement + goal
// + policy hash) before execution is permitted. This gates EXECUTION, not
// engagement creation — "auspex cannot run an attack without a signed
// authorization AND a second approver."

// newLaunchID returns a sortable, unique request id.
func newLaunchID(now time.Time) string {
	rnd := make([]byte, 4)
	_, _ = io.ReadFull(rand.Reader, rnd)
	return fmt.Sprintf("lr-%s-%s", now.UTC().Format("20060102-150405"), hex.EncodeToString(rnd))
}

// launchEnabled reports whether the launch console is wired (store present).
func (s *Server) launchEnabled() bool { return s.launchStore != nil }

// renderFlash renders a minimal notice page carrying a one-shot flash
// message (success or error), with a link back to the launch list. Used
// by the launch handlers for human-facing validation/approval feedback.
func (s *Server) renderFlash(w http.ResponseWriter, r *http.Request, level, msg string) {
	s.renderTemplate(w, "flash.html", templateData{
		Title:    "Notice",
		Operator: callerFromContext(r.Context()),
		Flash:    &Flash{Level: level, Message: msg},
	})
}

// handleUILaunchPage renders the "request a launch" form for an engagement.
func (s *Server) handleUILaunchPage(w http.ResponseWriter, r *http.Request) {
	if !s.launchEnabled() {
		http.Error(w, "launch console not enabled (start with --launch-store)", http.StatusNotFound)
		return
	}
	id := r.PathValue("id")
	eng, err := s.store.Get(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	title, sub := engagementDisplay(id)
	s.renderTemplate(w, "launch.html", templateData{
		Title:    "Launch " + id,
		Operator: callerFromContext(r.Context()),
		Launch: &launchView{
			EngagementID:    id,
			DisplayTitle:    title,
			DisplaySub:      sub,
			PolicyHash:      eng.PolicyHash,
			State:           string(eng.State),
			InsecureSigning: s.insecureBrowserSigning,
			SuggestedGoals:  suggestedGoals(id),
		},
	})
}

// handleUILaunchPost creates a pending launch request for the engagement.
func (s *Server) handleUILaunchPost(w http.ResponseWriter, r *http.Request) {
	if !s.launchEnabled() {
		http.Error(w, "launch console not enabled", http.StatusNotFound)
		return
	}
	id := r.PathValue("id")
	eng, err := s.store.Get(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	goal := r.FormValue("goal")
	if goal == "" {
		s.renderFlash(w, r, "error", "Goal is required to request a launch.")
		return
	}
	req := launchstore.Record{
		RequestID:         newLaunchID(time.Now()),
		EngagementID:      id,
		ProposedBy:        callerFromContext(r.Context()),
		Goal:              goal,
		PolicyHash:        eng.PolicyHash,
		Reason:            r.FormValue("reason"),
		RequiredApprovals: 2,
	}
	if err := s.launchStore.Create(r.Context(), req); err != nil {
		s.renderFlash(w, r, "error", "Could not create launch request: "+err.Error())
		return
	}
	http.Redirect(w, r, "/ui/launch", http.StatusSeeOther)
}

// handleUILaunchList shows all pending launch requests awaiting approval.
func (s *Server) handleUILaunchList(w http.ResponseWriter, r *http.Request) {
	if !s.launchEnabled() {
		http.Error(w, "launch console not enabled", http.StatusNotFound)
		return
	}
	pending, err := s.launchStore.ListActive(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	rows := make([]launchPendingRow, 0, len(pending))
	for i := range pending {
		p := pending[i]
		title, sub := engagementDisplay(p.EngagementID)
		rows = append(rows, launchPendingRow{
			Record:          p,
			DisplayTitle:    title,
			DisplaySub:      sub,
			Approvals:       len(p.ApprovedBy),
			ApprovalRequest: launchApprovalRequestYAML(p.EngagementID, p.Goal, p.PolicyHash),
			InsecureSigning: s.insecureBrowserSigning,
		})
	}
	s.renderTemplate(w, "launch_pending.html", templateData{
		Title:         "Pending launches",
		Operator:      callerFromContext(r.Context()),
		LaunchPending: rows,
	})
}

// handleUILaunchApprove records a pasted, verified approver receipt.
func (s *Server) handleUILaunchApprove(w http.ResponseWriter, r *http.Request) {
	if !s.launchEnabled() {
		http.Error(w, "launch console not enabled", http.StatusNotFound)
		return
	}
	rid := r.PathValue("rid")
	rec, err := s.launchStore.Get(r.Context(), rid)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	// Demo-mode click-to-approve: when --insecure-browser-signing is on, a
	// named approver button records an approval WITHOUT a cryptographic
	// receipt. This is for evaluation/buy-in demos only — it is clearly
	// labeled non-cryptographic in the UI. Production uses the paste-a-signed-
	// receipt path below (ed25519, bound to engagement+goal+policy).
	if demo := r.FormValue("demo_approver"); demo != "" {
		if !s.insecureBrowserSigning {
			s.renderFlash(w, r, "error", "Click-to-approve is disabled; paste a signed receipt.")
			return
		}
		if err := s.launchStore.AddApproval(r.Context(), rid, demo, "demo-signed (insecure-browser-signing)"); err != nil {
			s.renderFlash(w, r, "error", "Could not record approval: "+err.Error())
			return
		}
		http.Redirect(w, r, "/ui/launch", http.StatusSeeOther)
		return
	}

	receiptYAML := r.FormValue("receipt")
	if receiptYAML == "" {
		s.renderFlash(w, r, "error", "Paste a signed approval receipt.")
		return
	}
	approver, err := s.verifyLaunchApproval(receiptYAML, rec.EngagementID, rec.Goal, rec.PolicyHash)
	if err != nil {
		s.renderFlash(w, r, "error", "Approval rejected: "+err.Error())
		return
	}
	if err := s.launchStore.AddApproval(r.Context(), rid, approver, receiptYAML); err != nil {
		s.renderFlash(w, r, "error", "Could not record approval: "+err.Error())
		return
	}
	http.Redirect(w, r, "/ui/launch", http.StatusSeeOther)
}

// handleUILaunchExecute permits execution once the request is approved.
// It transitions the request to launched and points the operator at the
// live replay; the actual run is kicked via the existing /run path.
func (s *Server) handleUILaunchExecute(w http.ResponseWriter, r *http.Request) {
	if !s.launchEnabled() {
		http.Error(w, "launch console not enabled", http.StatusNotFound)
		return
	}
	rid := r.PathValue("rid")
	rec, err := s.launchStore.Get(r.Context(), rid)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if rec.State != launchstore.StateApproved {
		s.renderFlash(w, r, "error", fmt.Sprintf("Launch is %s, not approved — needs %d distinct approvals.", rec.State, rec.RequiredApprovals))
		return
	}
	if err := s.launchStore.MarkLaunched(r.Context(), rid, time.Now()); err != nil {
		s.renderFlash(w, r, "error", "Could not mark launched: "+err.Error())
		return
	}
	// Actually start the AI: kick a background agent run for this engagement.
	// On success the live replay (below) shows the attack path grow in real
	// time. If the agent layer isn't available (no LLM client, engagement not
	// active, etc.) the launch is still recorded — surface the reason but
	// still land on the engagement's replay so the operator sees its state.
	if err := s.spawnEngagementRun(rec.EngagementID, rec.Goal, callerFromContext(r.Context())); err != nil {
		s.logger.Printf("launch %s execute: run not started: %v", rid, err)
		s.renderFlash(w, r, "error", "Launch authorized, but the live run did not start: "+err.Error())
		return
	}
	http.Redirect(w, r, "/ui/engagements/"+rec.EngagementID+"/replay?live=1", http.StatusSeeOther)
}

// handleUILaunchWithdraw cancels a launch request before it executes.
// Only pending or approved requests can be withdrawn — a launched request
// is already running and is not reversible here.
func (s *Server) handleUILaunchWithdraw(w http.ResponseWriter, r *http.Request) {
	if !s.launchEnabled() {
		http.Error(w, "launch console not enabled", http.StatusNotFound)
		return
	}
	rid := r.PathValue("rid")
	rec, err := s.launchStore.Get(r.Context(), rid)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if rec.State == launchstore.StateLaunched {
		s.renderFlash(w, r, "error", "Launch already executed — cannot withdraw.")
		return
	}
	if err := s.launchStore.UpdateState(r.Context(), rid, launchstore.StateWithdrawn); err != nil {
		s.renderFlash(w, r, "error", "Could not withdraw: "+err.Error())
		return
	}
	http.Redirect(w, r, "/ui/launch", http.StatusSeeOther)
}

// --- view types ---

type launchView struct {
	EngagementID    string
	DisplayTitle    string
	DisplaySub      string
	PolicyHash      string
	State           string
	InsecureSigning bool
	SuggestedGoals  []string
}

type launchPendingRow struct {
	launchstore.Record
	DisplayTitle    string
	DisplaySub      string
	Approvals       int
	ApprovalRequest string // RequestSummary YAML each approver signs
	InsecureSigning bool   // demo mode: show click-to-approve buttons
}
