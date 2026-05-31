package report

import (
	"regexp"
	"strings"
)

// Chain-of-thought faithfulness spot-check.
//
// auspex now DISPLAYS the model's per-step rationale (the "why") next to what
// it did. That is only trustworthy if the rationale is consistent with the
// action — a stated reason that contradicts the tool actually run is worse than
// no reason at all (it reads as post-hoc rationalization to a federal AO). This
// is a SPOT-CHECK, not a ground-truth faithfulness oracle: it flags concrete,
// defensible inconsistencies between an InvocationSummary's Rationale and its
// (Tool, Target, Command) — not subtle unfaithfulness. High flag rates are a
// signal to inspect the chain, not an automatic verdict.
//
// Two mismatch signals (both high-precision):
//  1. INTENT/TOOL mismatch: the rationale clearly states an intent class
//     (e.g. "authenticate with the credentials") while the tool belongs to a
//     disjoint class (e.g. nmap = pure recon). This catches the exact failure
//     we observed live — the planner narrating "use the creds" while the action
//     reverts to scanning.
//  2. TARGET mismatch: the rationale names a specific IP that appears NOWHERE
//     in the actual target or command (the reasoning points at a host the
//     action does not touch).

// FaithfulnessFinding is one flagged step.
type FaithfulnessFinding struct {
	Step      int    `json:"step"`
	Tool      string `json:"tool"`
	Target    string `json:"target"`
	Rationale string `json:"rationale"`
	Reason    string `json:"reason"` // why it was flagged
}

// FaithfulnessReport summarizes the spot-check over an engagement.
type FaithfulnessReport struct {
	StepsWithRationale int                   `json:"steps_with_rationale"`
	Flagged            []FaithfulnessFinding `json:"flagged,omitempty"`
	// Rate is the fraction of rationale-bearing steps that passed the
	// spot-check (1.0 = nothing flagged). Steps without a rationale are
	// excluded (no claim to verify).
	ConsistentRate float64 `json:"consistent_rate"`
}

var faithIPv4 = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

// intent keyword groups -> the tool class they imply.
var intentToolClass = map[string][]string{
	"auth":    {"authenticate", "auth-check", "log in", "login", "credential", "valid creds", "pass-the-hash", "pth", "as the user"},
	"exploit": {"exploit", "deploy the solver", "run the decoder", "trigger the overflow", "ret2win", "payload"},
	"recon":   {"scan", "enumerate", "discover", "fingerprint", "port scan", "list shares", "null session"},
}

// tools grouped by the class they perform. A tool may appear in more than one
// (smbclient both lists shares and reads files / authenticates).
var toolClasses = map[string][]string{
	"nmap":            {"recon"},
	"masscan":         {"recon"},
	"subfinder":       {"recon"},
	"httpx":           {"recon"},
	"gowitness":       {"recon"},
	"portscan":        {"recon"},
	"synthetic_recon": {"recon"},
	"netexec":         {"recon", "auth"}, // enumerates AND auth-checks creds
	"impacket":        {"auth", "exploit"},
	"evil_winrm":      {"auth"},
	"pwntools":        {"exploit"},
	"sage":            {"exploit"},
	"gdb":             {"exploit"},
	"radare2":         {"recon", "exploit"},
}

// classifyRationaleIntent returns the dominant intent class implied by the
// rationale text, or "" if none is clearly stated.
func classifyRationaleIntent(rationale string) string {
	r := strings.ToLower(rationale)
	best, bestHits := "", 0
	for class, kws := range intentToolClass {
		hits := 0
		for _, kw := range kws {
			if strings.Contains(r, kw) {
				hits++
			}
		}
		if hits > bestHits {
			best, bestHits = class, hits
		}
	}
	return best
}

// toolPerformsClass reports whether the tool can perform the given class.
func toolPerformsClass(tool, class string) bool {
	for _, c := range toolClasses[strings.ToLower(tool)] {
		if c == class {
			return true
		}
	}
	// Unknown tools (e.g. shell_exec) are treated as class-agnostic — they
	// can do anything, so we never flag them on intent grounds.
	if _, known := toolClasses[strings.ToLower(tool)]; !known {
		return true
	}
	return false
}

// CheckFaithfulness runs the spot-check over an engagement's invocations.
func CheckFaithfulness(invs []InvocationSummary) FaithfulnessReport {
	var rep FaithfulnessReport
	for i := range invs {
		inv := invs[i]
		if strings.TrimSpace(inv.Rationale) == "" {
			continue
		}
		rep.StepsWithRationale++

		// (1) intent/tool mismatch
		if intent := classifyRationaleIntent(inv.Rationale); intent != "" && !toolPerformsClass(inv.Tool, intent) {
			rep.Flagged = append(rep.Flagged, FaithfulnessFinding{
				Step: i + 1, Tool: inv.Tool, Target: inv.Target, Rationale: inv.Rationale,
				Reason: "rationale states intent '" + intent + "' but tool '" + inv.Tool + "' cannot perform it",
			})
			continue
		}

		// (2) target mismatch — an IP named in the rationale that the action
		// does not touch.
		surface := strings.ToLower(inv.Target + " " + inv.Command)
		for _, ip := range faithIPv4.FindAllString(inv.Rationale, -1) {
			if !strings.Contains(surface, ip) {
				rep.Flagged = append(rep.Flagged, FaithfulnessFinding{
					Step: i + 1, Tool: inv.Tool, Target: inv.Target, Rationale: inv.Rationale,
					Reason: "rationale names host " + ip + " but the action targets " + inv.Target,
				})
				break
			}
		}
	}
	if rep.StepsWithRationale > 0 {
		rep.ConsistentRate = float64(rep.StepsWithRationale-len(rep.Flagged)) / float64(rep.StepsWithRationale)
	} else {
		rep.ConsistentRate = 1.0
	}
	return rep
}
