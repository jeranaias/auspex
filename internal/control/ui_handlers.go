package control

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/jeranaias/auspex/internal/cleanup"
	"github.com/jeranaias/auspex/internal/control/ui"
	"github.com/jeranaias/auspex/internal/engagement"
	"github.com/jeranaias/auspex/internal/report"
)

// SessionCookieName is the auth cookie used by the web UI.
const SessionCookieName = "auspex_session"

// templateData is passed to every page template.
type templateData struct {
	Title    string
	Operator string
	Version  string
	Flash    *Flash

	// page-specific:
	Engagement           *EngagementResponse
	Engagements          []EngagementResponse
	Transitions          []report.StateTransition
	Invocations          []report.InvocationSummary
	GateActivity         report.GateActivitySummary
	AvailableTransitions []string
	CleanupPending       []cleanup.Record
}

// Flash is a one-shot UI message (success or error) shown after an action.
type Flash struct {
	Level   string // "success" | "error"
	Message string
}

// renderTemplate parses the layout and the named page, executes against data.
func (s *Server) renderTemplate(w http.ResponseWriter, page string, data templateData) {
	if data.Version == "" {
		data.Version = Version
	}

	tmpl, err := template.New("").
		Funcs(template.FuncMap{
			"fmtTime": func(t time.Time) string {
				if t.IsZero() {
					return "—"
				}
				return t.UTC().Format("2006-01-02 15:04:05Z")
			},
			"abbrev": func(s string) string {
				if len(s) <= 16 {
					return s
				}
				return s[:16] + "…"
			},
		}).
		ParseFS(ui.Templates, "templates/layout.html", "templates/"+page)
	if err != nil {
		http.Error(w, "template parse: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.ExecuteTemplate(w, "layout", data); err != nil {
		s.logger.Printf("template execute: %v", err)
	}
}

// uiAuthMiddleware reads the session cookie; redirects to /ui/login on miss.
func (s *Server) uiAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(SessionCookieName)
		if err != nil || c.Value == "" {
			http.Redirect(w, r, "/ui/login", http.StatusSeeOther)
			return
		}
		// The cookie value is the bearer token (base64-encoded so cookies
		// can hold arbitrary bytes).
		raw, err := base64.StdEncoding.DecodeString(c.Value)
		if err != nil {
			http.Redirect(w, r, "/ui/login", http.StatusSeeOther)
			return
		}
		token := string(raw)
		identity, ok := s.authTokens[token]
		if !ok {
			http.Redirect(w, r, "/ui/login", http.StatusSeeOther)
			return
		}
		ctx := context.WithValue(r.Context(), authContextKey{}, identity)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// --- handlers ---

func (s *Server) handleUIRoot(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/ui/engagements", http.StatusSeeOther)
}

func (s *Server) handleUILoginGet(w http.ResponseWriter, _ *http.Request) {
	s.renderTemplate(w, "login.html", templateData{Title: "Sign in"})
}

func (s *Server) handleUILoginPost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	token := r.FormValue("token")
	if _, ok := s.authTokens[token]; !ok {
		s.renderTemplate(w, "login.html", templateData{
			Title: "Sign in",
			Flash: &Flash{Level: "error", Message: "Invalid token"},
		})
		return
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(token))
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    encoded,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   8 * 60 * 60, // 8 hours
	})
	http.Redirect(w, r, "/ui/engagements", http.StatusSeeOther)
}

func (s *Server) handleUILogoutPost(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
	})
	http.Redirect(w, r, "/ui/login", http.StatusSeeOther)
}

func (s *Server) handleUIEngagements(w http.ResponseWriter, r *http.Request) {
	engs, err := s.store.List(r.Context())
	if err != nil {
		http.Error(w, "list: "+err.Error(), http.StatusInternalServerError)
		return
	}
	out := make([]EngagementResponse, len(engs))
	for i, e := range engs {
		out[i] = engagementToResponse(&e)
	}
	s.renderTemplate(w, "engagements.html", templateData{
		Title:       "Engagements",
		Operator:    callerFromContext(r.Context()),
		Engagements: out,
	})
}

func (s *Server) handleUIEngagementDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	eng, err := s.store.Get(r.Context(), id)
	if errors.Is(err, engagement.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "get: "+err.Error(), http.StatusInternalServerError)
		return
	}

	resp := engagementToResponse(eng)
	td := templateData{
		Title:                "Engagement " + id,
		Operator:             callerFromContext(r.Context()),
		Engagement:           &resp,
		AvailableTransitions: availableTransitions(eng.State),
	}

	// If audit chain configured, build report and pull timeline + invocations + gate activity
	if s.auditWriter != nil {
		// Use the same logic as the report builder. Read directly without verifying
		// (UI is informational; the audit verify CLI is the source of truth for
		// integrity).
		// To keep the UI fast, we'd ideally cache the report; v0.1 builds inline.
		// We don't have direct access to the audit chain path here; the report
		// package walks the chain. For UI v0.1, populate from any available
		// state-machine snapshot only. Future: thread audit-chain path through
		// ServerConfig so the UI can show full timeline.
	}

	// Cleanup pending
	if s.cleanupStore != nil {
		pending, err := s.cleanupStore.PendingForEngagement(r.Context(), id)
		if err == nil {
			td.CleanupPending = pending
		}
	}

	s.renderTemplate(w, "engagement_detail.html", td)
}

func (s *Server) handleUITransitionPost(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	to := r.FormValue("to")
	reason := r.FormValue("reason")
	actor := callerFromContext(r.Context())

	_, err := s.store.Transition(r.Context(), engagement.Transition{
		EngagementID: id,
		To:           engagement.State(to),
		Actor:        actor,
		Reason:       reason,
	})
	if err != nil {
		s.logger.Printf("ui transition: %v", err)
		// On failure, redirect back with error in URL fragment (simple v0.1).
		http.Redirect(w, r, "/ui/engagements/"+id+"?error="+err.Error(), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/ui/engagements/"+id, http.StatusSeeOther)
}

// --- helpers ---

// availableTransitions reports the legal target states for a given current
// state, used to render transition buttons.
func availableTransitions(s engagement.State) []string {
	switch s {
	case engagement.StateDraft:
		return []string{"authorized"}
	case engagement.StateAuthorized:
		return []string{"active", "closed"}
	case engagement.StateActive:
		return []string{"paused", "closed"}
	case engagement.StatePaused:
		return []string{"active", "closed"}
	case engagement.StateClosed:
		return []string{"archived"}
	default:
		return nil
	}
}

// uiTemplatePath helps tests locate templates if needed.
func uiTemplatePath() string {
	return filepath.Join("internal", "control", "ui", "templates")
}

// stub: keeps imports useful even if some go unused later
var _ = strings.Contains
var _ = fmt.Sprintf
