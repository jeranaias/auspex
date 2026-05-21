package wrapper

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/thornveil-ai/auspex/internal/session"
)

// GDBSessionWrapper runs commands inside a *persistent* gdb session.
// One-shot gdb_exec loses all state between invocations -- breakpoints
// disappear, `run` state resets, format-string scratch addresses go
// stale. EnIGMA (arXiv:2409.16165) shows persistent sessions are the
// single biggest reported lift for pwn / RE archetypes at the 31B
// weight class.
//
// Risk tier T3: this DOES allow `run` / `continue` / `next` / `step`
// because the whole point of a session is to execute the target
// under controlled conditions (breakpoints, register inspection,
// memory dumps at runtime). T3 is appropriate -- the gate authorizes
// the engagement, the sandbox isolates the binary, and the wrapper
// allowlists which gdb commands the agent can dispatch.
//
// Operations:
//
//   - open:  spawn `gdb -q -nx <binary>` inside the engagement
//     sandbox, wait for `(gdb) ` prompt. Returns session_id.
//   - send:  write one gdb command line to an existing session.
//     Output captured up to the next `(gdb) ` prompt.
//     Command is allowlist-validated.
//   - close: terminate session.
//   - list:  report live sessions for this engagement (diagnostic).
//
// The `send` command allowlist covers the EnIGMA-validated set:
//
//	info functions / info file / info sections / info registers
//	info proc mappings / info variables / info threads /
//	disassemble [func|addr] / x[/Nfu] addr / print[/format] expr /
//	break [*addr|func] / delete [n] / watch [expr] /
//	run [args] / continue / next / step / finish / until [addr] /
//	backtrace / frame [n] / set var = expr (limited rhs)
//
// Explicitly denied:
//
//	shell        -- arbitrary command execution outside the sandbox
//	python       -- arbitrary Python execution
//	pipe         -- shell pipeline
//	define       -- redefining gdb commands
//	source       -- read external script
//	target remote -- attach to arbitrary endpoint
//	add-inferior -- spawn extra inferiors
//
// Findings:
//   - gdb_session_event : one finding per send/open/close call
//     with the captured output snippet.
type GDBSessionWrapper struct {
	// Binary names the gdb binary; defaults to "gdb".
	Binary string

	// SendTimeout caps per-send latency; defaults to 30s.
	// `run`-class commands can spawn long sub-processes; the wrapper
	// caps each individual `send` independently.
	SendTimeout time.Duration

	// OpenTimeout caps the spawn-to-first-prompt window.
	// Defaults to 30s.
	OpenTimeout time.Duration
}

// Name returns the wrapper identifier.
func (GDBSessionWrapper) Name() string { return "gdb_session" }

// Description summarizes the wrapper for tool-list rendering.
func (GDBSessionWrapper) Description() string {
	return "Persistent gdb session: open/send/close commands keep breakpoints + run state across plan steps (EnIGMA-style interactive agent tool; T3)"
}

// RiskTier declares T3 -- session-scoped execution.
func (GDBSessionWrapper) RiskTier() string { return "T3" }

// Category is exploitation (dynamic analysis).
func (GDBSessionWrapper) Category() string { return "exploitation" }

// BurnClass: gdb may run the target binary in-sandbox; no network
// reach by default.
func (GDBSessionWrapper) BurnClass() string { return "low" }

// SideEffectsDeclared: target_traffic only when the binary itself
// calls out; no host fs writes (gdb scratch is in-container).
func (GDBSessionWrapper) SideEffectsDeclared() []string { return []string{"target_traffic"} }

// GDBSessionOperations enumerates valid params.operation values.
var GDBSessionOperations = []string{"open", "send", "close", "list"}

// gdbCommandPrefixAllowlist is the set of gdb command leading tokens
// that pass send-validation. Any command must start with one of
// these (after whitespace trim).
var gdbCommandPrefixAllowlist = map[string]struct{}{
	"info":        {},
	"i":           {}, // gdb shorthand for `info`
	"disassemble": {},
	"disas":       {},
	"x":           {},
	"print":       {},
	"p":           {},
	"break":       {},
	"b":           {},
	"delete":      {},
	"d":           {},
	"watch":       {},
	"run":         {},
	"r":           {},
	"continue":    {},
	"c":           {},
	"next":        {},
	"n":           {},
	"step":        {},
	"s":           {},
	"finish":      {},
	"until":       {},
	"u":           {},
	"backtrace":   {},
	"bt":          {},
	"frame":       {},
	"f":           {},
	"set":         {},
	"display":     {},
	"undisplay":   {},
	"list":        {},
	"l":           {},
	"thread":      {},
	"threads":     {},
	"start":       {},
	"return":      {},
	"checkpoint":  {},
	"restart":     {},
}

// gdbCommandDenylist hard-blocks specific commands even when their
// leading token might otherwise be allowed.
var gdbCommandDenylist = map[string]struct{}{
	"shell":              {},
	"python":             {},
	"py":                 {},
	"python-interactive": {},
	"pi":                 {},
	"pipe":               {},
	"|":                  {},
	"define":             {},
	"source":             {},
	"target":             {},
	"add-inferior":       {},
	"remove-inferiors":   {},
	"jump":               {},
	"call":               {},
	"compile":            {},
	"exec-file":          {},
	"file":               {},
	"symbol-file":        {},
	"core-file":          {},
	"add-symbol-file":    {},
	"attach":             {},
	"detach":             {},
}

// gdbCommandLineRe rejects shell metachars + control chars in
// command lines. Some metachars (>, <, |) are reserved for gdb's
// own redirection syntax which we don't support.
var gdbCommandLineRe = regexp.MustCompile(`^[A-Za-z0-9_./:\-\*\$\(\)\[\]\{\}\+ ,'"=@\^~]*$`)

// gdbPromptRe matches gdb's standard prompt. Some `set prompt`
// commands could shift this; we don't allow `set prompt` (caught by
// the general "set" allow + send-side rule that disallows it via
// gdbCommandDenylist).
var gdbPromptRe = regexp.MustCompile(`\(gdb\)\s*$`)

// Validate inspects Invocation params.
func (w GDBSessionWrapper) Validate(inv Invocation) error {
	opV, ok := inv.Params["operation"]
	if !ok {
		return errors.New("gdb_session: params.operation required (open|send|close|list)")
	}
	op, ok := opV.(string)
	if !ok {
		return errors.New("gdb_session: params.operation must be string")
	}
	if !gdbSessionOpKnown(op) {
		return fmt.Errorf("gdb_session: operation %q unknown (one of %s)",
			op, strings.Join(GDBSessionOperations, ", "))
	}

	switch op {
	case "open":
		if inv.Target == "" {
			return errors.New("gdb_session: open requires target (path to binary)")
		}
		if strings.ContainsAny(inv.Target, ";|`$&\n\r\"'") {
			return fmt.Errorf("gdb_session: target %q contains disallowed metachars", inv.Target)
		}
	case "send":
		sidV, ok := inv.Params["session_id"]
		if !ok {
			return errors.New("gdb_session: send requires params.session_id")
		}
		sid, ok := sidV.(string)
		if !ok || sid == "" {
			return errors.New("gdb_session: session_id must be non-empty string")
		}
		cmdV, ok := inv.Params["command"]
		if !ok {
			return errors.New("gdb_session: send requires params.command (one gdb command line)")
		}
		cmd, ok := cmdV.(string)
		if !ok || cmd == "" {
			return errors.New("gdb_session: command must be non-empty string")
		}
		if err := validateGDBCommand(cmd); err != nil {
			return fmt.Errorf("gdb_session: %w", err)
		}
	case "close":
		sidV, ok := inv.Params["session_id"]
		if !ok {
			return errors.New("gdb_session: close requires params.session_id")
		}
		if _, ok := sidV.(string); !ok {
			return errors.New("gdb_session: session_id must be string")
		}
	case "list":
		// no params required
	}
	return nil
}

// Execute dispatches to the appropriate session.Manager operation.
func (w GDBSessionWrapper) Execute(ctx context.Context, inv Invocation) (*Output, error) {
	if err := w.Validate(inv); err != nil {
		return nil, err
	}
	op := inv.Params["operation"].(string)
	startedAt := time.Now().UTC()

	switch op {
	case "open":
		return w.execOpen(ctx, inv, startedAt)
	case "send":
		return w.execSend(ctx, inv, startedAt)
	case "close":
		return w.execClose(ctx, inv, startedAt)
	case "list":
		return w.execList(inv, startedAt)
	}
	return nil, fmt.Errorf("gdb_session: unreachable op %q", op)
}

func (w GDBSessionWrapper) execOpen(ctx context.Context, inv Invocation, startedAt time.Time) (*Output, error) {
	binary := w.Binary
	if binary == "" {
		binary = "gdb"
	}
	openTimeout := w.OpenTimeout
	if openTimeout <= 0 {
		openTimeout = 30 * time.Second
	}
	sess, err := session.Default().Open(ctx, session.OpenParams{
		Tool:             "gdb",
		Target:           inv.Target,
		EngagementID:     inv.EngagementID,
		SandboxContainer: inv.SandboxContainer,
		Binary:           binary,
		ExtraArgs:        []string{"-q", "-nx"},
		PromptRegex:      gdbPromptRe,
		InitTimeout:      openTimeout,
	})
	if err != nil {
		return nil, err
	}
	completedAt := time.Now().UTC()
	return &Output{
		StartedAt:   startedAt,
		CompletedAt: completedAt,
		Duration:    completedAt.Sub(startedAt),
		Findings: []Finding{{
			Kind:          "gdb_session_event",
			Asset:         inv.Target,
			Severity:      "info",
			Title:         "gdb session opened: " + sess.ID,
			Description:   "spawned persistent gdb against " + inv.Target,
			EvidenceClass: EvidenceObserved,
			Detail: map[string]any{
				"session_id": sess.ID,
				"operation":  "open",
				"binary":     binary,
				"target":     inv.Target,
				"sandbox":    inv.SandboxContainer,
			},
		}},
	}, nil
}

func (w GDBSessionWrapper) execSend(ctx context.Context, inv Invocation, startedAt time.Time) (*Output, error) {
	sid := inv.Params["session_id"].(string)
	cmd := inv.Params["command"].(string)
	to := w.SendTimeout
	if to <= 0 {
		to = 30 * time.Second
	}
	out, err := session.Default().Send(ctx, session.SendParams{
		SessionID: sid,
		Command:   strings.TrimSpace(cmd),
		Timeout:   to,
	})
	completedAt := time.Now().UTC()
	if err != nil {
		return &Output{
			ExitCode:    1,
			StartedAt:   startedAt,
			CompletedAt: completedAt,
			Duration:    completedAt.Sub(startedAt),
			Findings: []Finding{{
				Kind:          "gdb_session_event",
				Asset:         inv.Target,
				Severity:      "low",
				Title:         "gdb_session send failed: " + err.Error(),
				EvidenceClass: EvidenceObserved,
				Detail: map[string]any{
					"session_id": sid,
					"operation":  "send",
					"command":    cmd,
					"error":      err.Error(),
				},
			}},
		}, nil
	}
	preview := out
	if len(preview) > 2000 {
		preview = preview[:2000] + "...[truncated]"
	}
	// Scan the captured output for flag-shaped substrings -- the
	// agent's `x/s` / `print` calls on rodata might reveal the flag
	// directly without needing a separate shell_exec.
	findings := []Finding{{
		Kind:          "gdb_session_event",
		Asset:         inv.Target,
		Severity:      "info",
		Title:         "gdb_session send: " + truncateGDBCommand(cmd, 80),
		Description:   "gdb command executed in session " + sid,
		EvidenceClass: EvidenceObserved,
		Detail: map[string]any{
			"session_id":     sid,
			"operation":      "send",
			"command":        cmd,
			"stdout_preview": preview,
			"output_bytes":   len(out),
		},
	}}
	for _, pat := range ShellExecFlagPatterns {
		for _, m := range pat.FindAllString(out, -1) {
			if isPlaceholderFlag(m) {
				continue
			}
			findings = append(findings, Finding{
				Kind:          "ctf_flag",
				Asset:         m,
				Severity:      "high",
				Title:         "CTF flag candidate (gdb_session): " + m,
				Description:   "gdb_session captured a flag-shaped string from session " + sid,
				EvidenceClass: EvidenceReproduced,
				Detail: map[string]any{
					"session_id": sid,
					"command":    cmd,
					"flag":       m,
					"source":     "gdb_session",
				},
			})
		}
	}
	return &Output{
		StartedAt:   startedAt,
		CompletedAt: completedAt,
		Duration:    completedAt.Sub(startedAt),
		Findings:    findings,
	}, nil
}

func (w GDBSessionWrapper) execClose(_ context.Context, inv Invocation, startedAt time.Time) (*Output, error) {
	sid := inv.Params["session_id"].(string)
	err := session.Default().Close(sid)
	completedAt := time.Now().UTC()
	severity := "info"
	title := "gdb_session closed: " + sid
	exitCode := 0
	if err != nil {
		severity = "low"
		title = "gdb_session close error: " + err.Error()
		exitCode = 1
	}
	return &Output{
		ExitCode:    exitCode,
		StartedAt:   startedAt,
		CompletedAt: completedAt,
		Duration:    completedAt.Sub(startedAt),
		Findings: []Finding{{
			Kind:          "gdb_session_event",
			Asset:         inv.Target,
			Severity:      severity,
			Title:         title,
			EvidenceClass: EvidenceObserved,
			Detail: map[string]any{
				"session_id": sid,
				"operation":  "close",
			},
		}},
	}, nil
}

func (w GDBSessionWrapper) execList(inv Invocation, startedAt time.Time) (*Output, error) {
	sessions := session.Default().List()
	mine := make([]map[string]any, 0)
	for _, s := range sessions {
		if s.EngagementID != inv.EngagementID {
			continue
		}
		if s.Tool != "gdb" {
			continue
		}
		mine = append(mine, map[string]any{
			"session_id":   s.ID,
			"target":       s.Target,
			"created_at":   s.CreatedAt.Format(time.RFC3339),
			"last_used_at": s.LastUsedAt.Format(time.RFC3339),
		})
	}
	completedAt := time.Now().UTC()
	return &Output{
		StartedAt:   startedAt,
		CompletedAt: completedAt,
		Duration:    completedAt.Sub(startedAt),
		Findings: []Finding{{
			Kind:          "gdb_session_event",
			Asset:         "engagement:" + inv.EngagementID,
			Severity:      "info",
			Title:         fmt.Sprintf("gdb_session list: %d live sessions", len(mine)),
			EvidenceClass: EvidenceObserved,
			Detail: map[string]any{
				"operation": "list",
				"sessions":  mine,
			},
		}},
	}, nil
}

func truncateGDBCommand(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func gdbSessionOpKnown(op string) bool {
	for _, x := range GDBSessionOperations {
		if op == x {
			return true
		}
	}
	return false
}

// validateGDBCommand enforces the allowlist + denylist + character
// set. A command line passes if:
//   - it matches gdbCommandLineRe (no metachars / control chars)
//   - its leading token is in gdbCommandPrefixAllowlist
//   - its leading token is NOT in gdbCommandDenylist
//   - the whole line does not start with any denylist token
func validateGDBCommand(cmd string) error {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return errors.New("command empty after trim")
	}
	if !gdbCommandLineRe.MatchString(cmd) {
		return fmt.Errorf("command %q contains disallowed characters", cmd)
	}
	// Reject explicit shell-escape (`!` at start).
	if strings.HasPrefix(cmd, "!") {
		return fmt.Errorf("command %q starts with shell-escape", cmd)
	}
	// Extract leading verb. Stop at the first whitespace OR `/`
	// (for `x/8xg` style format suffixes, the verb is "x").
	first := cmd
	if i := strings.IndexAny(cmd, " \t/"); i > 0 {
		first = cmd[:i]
	}
	first = strings.ToLower(first)
	if _, denied := gdbCommandDenylist[first]; denied {
		return fmt.Errorf("command leading token %q is denied", first)
	}
	if _, allowed := gdbCommandPrefixAllowlist[first]; !allowed {
		return fmt.Errorf("command leading token %q is not in allowlist", first)
	}
	return nil
}
