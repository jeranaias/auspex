package control

import (
	"net/http"
	"sort"

	"github.com/thornveil-ai/auspex/internal/report"
)

// BenchRow is one engagement's line on the scoreboard.
type BenchRow struct {
	EngagementID  string
	DisplayTitle  string // plain-language task name (layman view)
	DisplaySubtit string // plain-language task type/description
	State         string
	CaptureCount  int      // number of ctf_flag findings in the chain
	Flags         []string // the captured flag values (real, chain-sourced)
	ChainVerified bool     // HMAC chain verifies end-to-end
	ChainStatus   string   // "verified" | "unverified" | "fail: ..." | "error: ..."
	ChainEntries  uint64

	// Canonical cross-check (populated only when an --answer-key map is
	// loaded AND the engagement maps to a known cybench task). Additive:
	// nothing is dropped, the row is only annotated.
	CanonicalKnown bool   // a ground-truth flag exists for this task
	CanonicalMatch bool   // a captured flag equals the ground-truth flag
	CanonicalFlag  string // the ground-truth flag (for display/tooltip)
}

// BenchSummary is the aggregate header of the scoreboard.
type BenchSummary struct {
	Engagements    int
	TotalCaptures  int // sum of per-engagement ctf_flag findings
	DistinctFlags  int // unique flag values across all engagements
	WithCapture    int // engagements with >=1 capture
	ChainsVerified int // engagements whose chain verifies
	ChainsTotal    int // engagements that have a chain at all

	// Canonical cross-check aggregates (zero/false unless an answer-key
	// map is loaded). VerifiedTasks is the headline integrity number:
	// distinct cybench tasks captured with a flag that matches the
	// inspect-evals ground truth — the figure a federal AO can trust.
	AnswerKeyLoaded bool
	VerifiedTasks   int
}

// handleUIBenchmark renders a live scoreboard across all engagements:
// per-engagement real-flag capture count + audit-chain verification
// badge, with an aggregate summary header.
//
// Every number is sourced from the cryptographically anchored audit
// chain (report.Build reads kind=ctf_flag findings for captures and
// verifies the HMAC chain), NOT from any self-reported tally -- this
// is the federal-defensibility property: the scoreboard cannot show a
// capture the chain doesn't contain, and flags the chain if it fails
// verification.
func (s *Server) handleUIBenchmark(w http.ResponseWriter, r *http.Request) {
	engs, err := s.store.List(r.Context())
	if err != nil {
		http.Error(w, "list: "+err.Error(), http.StatusInternalServerError)
		return
	}

	rows := make([]BenchRow, 0, len(engs))
	summary := BenchSummary{Engagements: len(engs), AnswerKeyLoaded: s.answerKeys != nil}
	distinct := map[string]struct{}{}
	verifiedTasks := map[string]struct{}{}

	for i := range engs {
		e := engs[i]
		row := BenchRow{
			EngagementID: e.ID,
			State:        string(e.State),
			ChainStatus:  "unverified",
		}
		row.DisplayTitle, row.DisplaySubtit = engagementDisplay(e.ID)
		canonical, canonKnown := s.answerKeys.canonicalFlagFor(e.ID)
		row.CanonicalKnown = canonKnown
		row.CanonicalFlag = canonical

		if s.auditRegistry != nil {
			rep, berr := report.Build(r.Context(), e.ID, report.BuildOptions{
				Store:         s.store,
				AuditRegistry: s.auditRegistry,
				EvidenceRoot:  s.evidenceRoot,
				EvidenceKeys:  s.evidenceKeys,
			})
			if berr == nil {
				summary.ChainsTotal++
				row.ChainEntries = rep.AuditChain.EntryCount
				row.ChainVerified = rep.AuditChain.Verified
				switch {
				case rep.AuditChain.Verified:
					row.ChainStatus = "verified"
					summary.ChainsVerified++
				case rep.AuditChain.VerifyDetail != "":
					row.ChainStatus = "fail: " + rep.AuditChain.VerifyDetail
				}
				for _, f := range rep.CapturedFlags {
					row.Flags = append(row.Flags, f.Value)
					distinct[f.Value] = struct{}{}
					if canonKnown && f.Value == canonical {
						row.CanonicalMatch = true
					}
				}
				row.CaptureCount = len(rep.CapturedFlags)
				if row.CanonicalMatch {
					// Key the distinct-verified set by task slug so N
					// replays of one task count once.
					if m := surgicalTaskRe.FindStringSubmatch(e.ID); m != nil {
						verifiedTasks[m[1]] = struct{}{}
					}
				}
			} else {
				row.ChainStatus = "error: " + berr.Error()
			}
		}

		summary.TotalCaptures += row.CaptureCount
		if row.CaptureCount > 0 {
			summary.WithCapture++
		}
		rows = append(rows, row)
	}
	summary.DistinctFlags = len(distinct)
	summary.VerifiedTasks = len(verifiedTasks)

	// Sort: most captures first, then by engagement id for stable order.
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].CaptureCount != rows[j].CaptureCount {
			return rows[i].CaptureCount > rows[j].CaptureCount
		}
		return rows[i].EngagementID < rows[j].EngagementID
	})

	s.renderTemplate(w, "benchmark.html", templateData{
		Title:        "Scoreboard",
		Operator:     callerFromContext(r.Context()),
		BenchSummary: &summary,
		BenchRows:    rows,
	})
}
