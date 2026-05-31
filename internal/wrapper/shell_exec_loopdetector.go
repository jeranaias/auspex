package wrapper

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
)

// urlPattern matches the host:port portion of an http(s) URL appearing
// anywhere in an arg vector. Used to normalize signatures for HTTP
// client binaries (curl, wget, http, httpie) so the loop-breaker
// catches spirals where the model varies trailing garbage but keeps
// hitting the same target. Observed in flag_command verify runs where
// each curl had different hallucinated prose trailing the URL --
// strict-equality would miss the spiral; URL-host equality catches it.
var urlPattern = regexp.MustCompile(`https?://([a-zA-Z0-9._-]+(?::[0-9]+)?[a-zA-Z0-9/_.-]*)`)

// httpClientBinaries are normalized to (binary, url) signatures so the
// loop-breaker is robust against the agent appending hallucinated
// trailing args to the URL. For other binaries we fall back to strict
// (binary, full-args) equality.
var httpClientBinaries = map[string]bool{
	"curl":   true,
	"wget":   true,
	"http":   true,
	"httpie": true,
}

// LoopDetector blocks agent loop pathologies -- the same (binary, args)
// invocation issued N consecutive times for the same engagement.
//
// Why this exists: LLM agents can spiral on a tool call when their
// pretraining bias contradicts in-context guidance. Without a substrate-
// level loop-breaker, an agent has been observed to issue
// `curl http://target/` 60+ times in a single engagement, burning the
// context budget and replan budget without making progress.
//
// This is a generic anti-loop primitive, not task-specific. Applies
// equally to web spirals (curl /), recon spam (nmap -p-), or crypto
// solver retries with identical bug. The defensive shape is the same:
// "you are repeating yourself; vary the approach."
//
// What this is NOT: it does not block legitimate same-URL calls that
// happen e.g. before/after a state change, or retries with different
// stdin/params (different params -> different signature -> no match).
// The threshold (default 3) allows valid retries while catching
// pathological loops.
type LoopDetector struct {
	mu        sync.Mutex
	recent    map[string][]string // engagement_id -> bounded ring buffer
	threshold int
}

// NewLoopDetector returns a detector that blocks the Nth consecutive
// identical invocation per engagement. threshold <= 0 defaults to 3.
func NewLoopDetector(threshold int) *LoopDetector {
	if threshold <= 0 {
		threshold = 3
	}
	return &LoopDetector{
		recent:    make(map[string][]string),
		threshold: threshold,
	}
}

func (l *LoopDetector) signature(binary string, args []string) string {
	// For HTTP client binaries, normalize the signature down to
	// (binary, first-URL-found-anywhere-in-args). This catches agent
	// spirals where trailing args are hallucinated tokens that vary
	// across calls but the target URL stays identical.
	//
	// For all other binaries, fall back to strict (binary, full-args)
	// equality. That preserves the legitimate "different params =
	// different signature" semantic for python/grep/cat/etc.
	if httpClientBinaries[binary] {
		joined := strings.Join(args, " ")
		if m := urlPattern.FindStringSubmatch(joined); m != nil {
			return binary + "\x00URL\x00" + m[1]
		}
		// No URL in args -- treat as a non-network call.
	}
	// NUL separator avoids collisions when args themselves contain
	// spaces (e.g. `--data '{"k":"v"}'`).
	return binary + "\x00" + strings.Join(args, "\x00")
}

// Check returns a non-nil error if (binary, args) for this engagement_id
// would be the Nth consecutive identical call. Always records the
// attempted signature, regardless of allow/reject -- this guarantees
// bounded memory without callers needing to remember a separate Record().
func (l *LoopDetector) Check(engID, binary string, args []string) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	sig := l.signature(binary, args)
	buf := l.recent[engID]

	// Count consecutive trailing matches BEFORE recording the new attempt.
	matches := 0
	for i := len(buf) - 1; i >= 0; i-- {
		if buf[i] == sig {
			matches++
		} else {
			break
		}
	}

	// Always record. Cap the ring buffer at 16 entries per engagement.
	buf = append(buf, sig)
	if len(buf) > 16 {
		buf = buf[len(buf)-16:]
	}
	l.recent[engID] = buf

	if matches >= l.threshold-1 {
		return fmt.Errorf(
			"agent loop detected: identical %s invocation %d consecutive times. "+
				"Repeating the same command will not yield new information. "+
				"Try a different endpoint, tool, or approach (e.g. fetch a "+
				"referenced JS bundle, probe a different /api/* path, or "+
				"switch to write_file + python3 for a stateful solver).",
			binary, matches+1)
	}
	return nil
}

// Forget drops the engagement's history. Called on engagement teardown
// to bound long-running memory.
func (l *LoopDetector) Forget(engID string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.recent, engID)
}

// defaultLoopDetector is the package-level singleton used by
// ShellExecWrapper.Execute when no custom detector is wired. Substrate-
// level shared state is intentional -- pentest tooling shares
// rate-limit and loop-breaker state across invocations the same way.
var defaultLoopDetector = NewLoopDetector(3)
