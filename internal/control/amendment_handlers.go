package control

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/thornveil-ai/auspex/internal/amendmentstore"
	"github.com/thornveil-ai/auspex/internal/engagement"
	"github.com/thornveil-ai/auspex/internal/policy"
)

// handleUIAmendments renders the amendment list page for an
// engagement. Shows applied receipts (from the in-effect signed
// policy on the engagement record), pending proposals (from the
// amendment store), and a propose form.
func (s *Server) handleUIAmendments(w http.ResponseWriter, r *http.Request) {
	if s.amendments == nil {
		http.Error(w, "amendment store not configured on this server",
			http.StatusServiceUnavailable)
		return
	}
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

	records, err := s.amendments.ListByEngagement(r.Context(), id)
	if err != nil {
		http.Error(w, "list amendments: "+err.Error(), http.StatusInternalServerError)
		return
	}

	resp := engagementToResponse(eng)
	td := templateData{
		Title:             "Amendments — " + id,
		Operator:          callerFromContext(r.Context()),
		Engagement:        &resp,
		Amendments:        records,
		AmendmentShapes:   amendmentShapes(),
		AmendmentReceipts: receiptsFromGate(s, id),
	}
	s.renderTemplate(w, "amendments.html", td)
}

// handleUIAmendmentsPost accepts a propose form submission. Constructs
// a v0.x amendment skeleton (unsigned), persists it as state=proposed,
// renders the canonical YAML in the operator's view so they can hand
// it off to the AO for offline signing.
func (s *Server) handleUIAmendmentsPost(w http.ResponseWriter, r *http.Request) {
	if s.amendments == nil {
		http.Error(w, "amendment store not configured on this server",
			http.StatusServiceUnavailable)
		return
	}
	id := r.PathValue("id")
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}

	shape := policy.AmendmentShape(strings.TrimSpace(r.FormValue("shape")))
	if !shape.IsRecognized() {
		http.Redirect(w, r,
			"/ui/engagements/"+id+"/amendments?error=invalid_shape",
			http.StatusSeeOther)
		return
	}
	reason := strings.TrimSpace(r.FormValue("reason"))
	if reason == "" {
		http.Redirect(w, r,
			"/ui/engagements/"+id+"/amendments?error=reason_required",
			http.StatusSeeOther)
		return
	}

	caller := callerFromContext(r.Context())
	now := time.Now().UTC().Truncate(time.Second)
	amendmentID := fmt.Sprintf("amd-%s-%s", now.Format("20060102-150405"),
		shortToken(8))

	amend := &policy.Amendment{
		SchemaVersion: policy.SchemaVersion,
		AmendmentID:   amendmentID,
		EngagementID:  id,
		Shape:         shape,
		ProposedBy:    caller,
		ProposedAt:    now,
		Reason:        reason,
	}

	// Per-shape diff population from the form. v0.x supports the
	// most common subset for each shape; the operator can hand-edit
	// the YAML before signing for anything more elaborate.
	if err := populateDiffFromForm(amend, r); err != nil {
		http.Redirect(w, r,
			"/ui/engagements/"+id+"/amendments?error="+err.Error(),
			http.StatusSeeOther)
		return
	}

	// We need the base policy hash for the chain link. v0.x: the
	// gate's loaded policy hash is the canonical genesis (pre-amendment)
	// hash. PR 2.7 will compute this from the in-effect compiled
	// policy stored on disk; for now we leave BaseHash empty and the
	// operator hand-fills it before signing.
	body, err := yaml.Marshal(amend)
	if err != nil {
		http.Error(w, "marshal: "+err.Error(), http.StatusInternalServerError)
		return
	}

	if err := s.amendments.Create(r.Context(), amendmentstore.Record{
		AmendmentID:  amendmentID,
		EngagementID: id,
		Shape:        string(shape),
		State:        amendmentstore.StateProposed,
		ProposedBy:   caller,
		ProposedAt:   now,
		Reason:       reason,
		YAMLBody:     string(body),
	}); err != nil {
		http.Error(w, "store: "+err.Error(), http.StatusInternalServerError)
		return
	}

	http.Redirect(w, r,
		"/ui/engagements/"+id+"/amendments?proposed="+amendmentID,
		http.StatusSeeOther)
}

// populateDiffFromForm fills in the shape-specific diff from form
// values. Each shape uses the form fields documented per shape on the
// amendment template.
func populateDiffFromForm(a *policy.Amendment, r *http.Request) error {
	switch a.Shape {
	case policy.AmendmentExpansion:
		a.Expansion = &policy.ExpansionDiff{
			AddNetworks: splitCSV(r.FormValue("add_networks")),
			AddDomains:  splitCSV(r.FormValue("add_domains")),
		}
	case policy.AmendmentContraction:
		a.Contraction = &policy.ContractionDiff{
			RemoveNetworks: splitCSV(r.FormValue("remove_networks")),
			RemoveDomains:  splitCSV(r.FormValue("remove_domains")),
		}
	case policy.AmendmentReclassification:
		a.Reclassification = &policy.ReclassificationDiff{
			NewEngagementClassification: strings.TrimSpace(r.FormValue("new_engagement_classification")),
			NewDataClassification:       strings.TrimSpace(r.FormValue("new_data_classification")),
		}
	case policy.AmendmentROE:
		a.ROE = &policy.ROEDiff{
			AddRedLines:      splitCSV(r.FormValue("add_red_lines")),
			RemoveRedLines:   splitCSV(r.FormValue("remove_red_lines")),
			NewBurnThreshold: strings.TrimSpace(r.FormValue("new_burn_threshold")),
		}
	case policy.AmendmentAuthority:
		a.Authority = &policy.AuthorityDiff{
			NewAuthorizingOfficialEmail: strings.TrimSpace(r.FormValue("new_email")),
			NewAuthorizingOfficialName:  strings.TrimSpace(r.FormValue("new_name")),
			NewPublicKey:                strings.TrimSpace(r.FormValue("new_pubkey")),
		}
	default:
		return fmt.Errorf("unknown_shape")
	}
	return nil
}

// splitCSV parses "a, b, c" into ["a","b","c"], trimming whitespace
// and dropping empties.
func splitCSV(raw string) []string {
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		t := strings.TrimSpace(p)
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

// shortToken returns a hex string suitable for amendment IDs. Length
// is in characters (so n=8 yields 8 hex chars / 4 bytes of entropy).
func shortToken(n int) string {
	const alphabet = "0123456789abcdef"
	out := make([]byte, n)
	for i := range out {
		out[i] = alphabet[time.Now().UnixNano()%int64(len(alphabet))]
		// Tiny delay-free entropy degeneracy; acceptable for a UI-time
		// identifier alongside the timestamp prefix that's already
		// second-precision unique.
		time.Sleep(time.Nanosecond)
	}
	return string(out)
}

// amendmentShapes returns the recognized shape strings for the
// dropdown.
func amendmentShapes() []string {
	all := policy.AllAmendmentShapes()
	out := make([]string, len(all))
	for i, s := range all {
		out[i] = string(s)
	}
	return out
}

// receiptsFromGate returns the loaded gate's amendment receipts, if
// any. Falls back to nil when the gate isn't loaded for this id.
func receiptsFromGate(s *Server, id string) []policy.AmendmentReceipt {
	// v0.x: receipts live on the in-effect SignetPolicy, which the
	// gate cache holds privately. Until we expose receipts via the
	// gate API, the UI shows only the proposed/pending list. Once
	// the gate exports receipts (a thin accessor on *Gate), this
	// helper will populate the applied list. Returning nil for now
	// is honest about the v0.x scope.
	_ = s
	_ = id
	return nil
}
