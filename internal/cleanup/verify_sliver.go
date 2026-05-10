package cleanup

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// SliverSessionLister is the dependency the implant_no_callback
// predicate uses to enumerate live Sliver sessions. The interface
// lets tests substitute a deterministic stub for the real
// `sliver-client sessions --json` invocation.
type SliverSessionLister interface {
	ListSessions(ctx context.Context) ([]SliverSession, error)
}

// SliverSession is a minimal session record. Only the fields
// implant_no_callback actually checks are decoded; sliver's full
// session schema includes far more, but the verifier doesn't need
// it.
type SliverSession struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Hostname      string    `json:"hostname"`
	IsDead        bool      `json:"is_dead"`
	LastCheckin   time.Time `json:"last_checkin"`
}

// IsActive reports whether the session counts as alive for the
// purposes of refusing engagement close.
//
// "Active" means: the session is not marked dead AND its last
// check-in is within ActiveCheckinWindow. A session that is_dead=true
// or has a stale last_checkin (no callback in the configured window)
// is considered cleanup-complete.
func (s *SliverSession) IsActive(window time.Duration, now time.Time) bool {
	if s.IsDead {
		return false
	}
	if s.LastCheckin.IsZero() {
		// No check-in ever recorded → can't prove activity but the
		// presence of the session entry itself counts.
		return true
	}
	return now.Sub(s.LastCheckin) < window
}

// DefaultActiveCheckinWindow is the absence-of-callback duration
// after which a session is considered no-longer-calling-back.
// Sliver implants beacon at configurable intervals; this default
// (15 min) is conservative enough to absorb 5-minute beacon jitter
// while not waiting hours after engagement close to confirm the
// cleanup.
const DefaultActiveCheckinWindow = 15 * time.Minute

// ImplantNoCallbackPredicate is the predicate name wrappers (Sliver
// in PR 3.5) declare when registering a cleanup record for an
// implant_session artifact.
const ImplantNoCallbackPredicate = "implant_no_callback"

// VerifyImplantNoCallback is the predicate implementation. Returns
// nil when no active sessions match the record's ScopeHandle
// (cleanup is verifiable); returns an error describing the
// still-active session when one is found.
//
// The matching rule: a session matches if its ID, Name, or Hostname
// equals the record's ScopeHandle. Wrappers populate ScopeHandle
// with the implant name (PR 3.5 sets it to the implant name); some
// pipelines may instead carry the session ID. Either match is
// sufficient.
func VerifyImplantNoCallback(ctx context.Context, lister SliverSessionLister, scopeHandle string, window time.Duration) error {
	if scopeHandle == "" {
		return errors.New("implant_no_callback: empty scope_handle")
	}
	if window <= 0 {
		window = DefaultActiveCheckinWindow
	}
	sessions, err := lister.ListSessions(ctx)
	if err != nil {
		return fmt.Errorf("list sessions: %w", err)
	}
	now := time.Now().UTC()
	for _, s := range sessions {
		if s.ID != scopeHandle && s.Name != scopeHandle && s.Hostname != scopeHandle {
			continue
		}
		if s.IsActive(window, now) {
			return fmt.Errorf("session %q still active (last_checkin=%s, is_dead=%v)",
				scopeHandle, s.LastCheckin.Format(time.RFC3339), s.IsDead)
		}
	}
	return nil
}

// CLISliverSessionLister calls `sliver-client sessions --json` and
// parses the output. The default lister; tests substitute fake
// listers via the SliverSessionLister interface.
//
// Sliver-client may output JSON either as a single array or one
// object per line; the parser tolerates both shapes.
type CLISliverSessionLister struct {
	// BinaryPath is the absolute path to the sliver client binary.
	// Empty resolves "sliver-client" via PATH at call time.
	BinaryPath string
}

// ListSessions invokes the CLI.
func (c *CLISliverSessionLister) ListSessions(ctx context.Context) ([]SliverSession, error) {
	bin := c.BinaryPath
	if bin == "" {
		resolved, err := exec.LookPath("sliver-client")
		if err != nil {
			alt, altErr := exec.LookPath("sliver")
			if altErr != nil {
				return nil, fmt.Errorf("sliver client binary not found on PATH: %w", err)
			}
			resolved = alt
		}
		bin = resolved
	}
	cmd := exec.CommandContext(ctx, bin, "sessions", "--json") //nolint:gosec
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("sliver sessions --json: %w", err)
	}
	return parseSliverSessions(out)
}

// parseSliverSessions reads sliver-client's session output. Tries
// JSON-array form first, then line-delimited JSON if that fails.
func parseSliverSessions(data []byte) ([]SliverSession, error) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, nil
	}
	if data[0] == '[' {
		var sessions []SliverSession
		if err := json.Unmarshal(data, &sessions); err == nil {
			return sessions, nil
		}
		// fall through to line form
	}
	var sessions []SliverSession
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var s SliverSession
		if err := json.Unmarshal(line, &s); err == nil {
			sessions = append(sessions, s)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return sessions, nil
}

// FixedSessionLister is a test helper that returns a fixed list of
// sessions regardless of context. Lets the engagement state machine
// test confirm-or-refuse close behavior deterministically.
type FixedSessionLister struct {
	Sessions []SliverSession
	Err      error
}

// ListSessions returns the fixed list.
func (f *FixedSessionLister) ListSessions(_ context.Context) ([]SliverSession, error) {
	if f.Err != nil {
		return nil, f.Err
	}
	out := make([]SliverSession, len(f.Sessions))
	copy(out, f.Sessions)
	return out, nil
}

// SessionDescription returns a human-readable summary of the
// supplied sessions for inclusion in audit detail or operator
// messages.
func SessionDescription(sessions []SliverSession) string {
	parts := make([]string, 0, len(sessions))
	for _, s := range sessions {
		parts = append(parts, fmt.Sprintf("%s(%s)", s.Name, s.ID))
	}
	return strings.Join(parts, ", ")
}
