// Package session provides a process-wide manager for *persistent*
// interactive tool sessions (gdb, radare2, netcat). One-shot wrappers
// like gdb_exec / radare2_exec lose all state between calls --
// breakpoints don't survive, the "current function" in radare2 resets,
// and netcat sessions can't multiplex request/response over a stable
// TCP connection. EnIGMA (arXiv:2409.16165) shows this is the single
// biggest correctness tax on agent runs against pwn / RE / network
// tasks at the 31B weight class.
//
// The Manager spawns a long-lived child process per session, keeps
// stdin/stdout pipes open, and exposes Send to write a command + read
// the response back up to a configurable prompt regex (gdb: `(gdb) `;
// radare2: `[0xADDR]> `; nc: timeout-based). Sessions are keyed by a
// random session-id so the agent can multiplex multiple concurrent
// gdb instances for cross-binary work.
//
// Sessions run inside the engagement sandbox container when one is
// supplied: `docker exec -i <container> gdb -q <binary>`. Without a
// sandbox the session is on the host (dev / smoke-test path).
package session

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"crypto/rand"
	"encoding/hex"
)

// Session represents one live interactive-tool subprocess. The
// Manager owns the Session; callers reference it by ID.
type Session struct {
	ID               string
	Tool             string // "gdb" | "radare2" | "nc" -- matches a wrapper.
	Target           string // path to binary / host:port
	EngagementID     string
	SandboxContainer string // empty for host execution
	CreatedAt        time.Time
	LastUsedAt       time.Time

	cmd      *exec.Cmd
	stdin    io.WriteCloser
	stdout   io.ReadCloser
	stderr   io.ReadCloser
	promptRe *regexp.Regexp

	// bytes is the per-session byte channel fed by a single
	// reader goroutine. Consolidates reads so multiple
	// readUntilPrompt calls (open + each send) don't race on the
	// underlying bufio.Reader.
	bytes chan readResult
	stop  chan struct{} // signals the reader goroutine to exit

	closeOnce sync.Once
	closed    bool
	closeErr  error
}

type readResult struct {
	b   byte
	err error
}

// Manager tracks live sessions. Process-global -- callers fetch the
// shared instance via Default().
type Manager struct {
	mu        sync.Mutex
	sessions  map[string]*Session
	ttl       time.Duration // idle TTL; sessions reaped after this long
	maxPerKey int           // hard cap per (engagement, tool, target)
}

// NewManager constructs a Manager. Caller must Start() a janitor
// goroutine separately if TTL reaping is desired (left to the
// integration so tests don't need to deal with goroutine cleanup).
func NewManager() *Manager {
	return &Manager{
		sessions:  make(map[string]*Session),
		ttl:       15 * time.Minute,
		maxPerKey: 4,
	}
}

var defaultManager = NewManager()

// Default returns the process-wide manager. Wrappers call this so
// session state is shared across invocations within one auspex-control
// process. Cleared on process restart -- sessions don't persist
// across control plane restarts.
func Default() *Manager { return defaultManager }

// OpenParams describes what to spawn.
type OpenParams struct {
	Tool             string
	Target           string
	EngagementID     string
	SandboxContainer string
	// Binary names the tool executable (defaults to Tool).
	Binary string
	// ExtraArgs are tool-specific args prepended before Target.
	// gdb: ["-q", "-nx"]; radare2: ["-q", "-A"]; nc: [host, port].
	ExtraArgs []string
	// PromptRegex is the regex applied to stdout to detect when a
	// command's output has finished. Required.
	PromptRegex *regexp.Regexp
	// InitTimeout caps how long to wait for the first prompt after
	// spawn (model load + symbol parsing for gdb on a large binary
	// can take a few seconds). Defaults to 30s.
	InitTimeout time.Duration
}

// Open spawns a new interactive session and returns its ID. It
// reads stdout until PromptRegex matches (or InitTimeout fires),
// confirming the tool is ready to accept commands.
func (m *Manager) Open(ctx context.Context, p OpenParams) (*Session, error) {
	if p.Tool == "" {
		return nil, errors.New("session.Open: Tool required")
	}
	if p.PromptRegex == nil {
		return nil, errors.New("session.Open: PromptRegex required")
	}
	binary := p.Binary
	if binary == "" {
		binary = p.Tool
	}
	if p.InitTimeout <= 0 {
		p.InitTimeout = 30 * time.Second
	}

	m.mu.Lock()
	// Enforce per-key cap. Key = (engagement, tool, target).
	key := p.EngagementID + "|" + p.Tool + "|" + p.Target
	n := 0
	for _, s := range m.sessions {
		if (s.EngagementID+"|"+s.Tool+"|"+s.Target) == key && !s.closed {
			n++
		}
	}
	if n >= m.maxPerKey {
		m.mu.Unlock()
		return nil, fmt.Errorf("session.Open: per-key cap %d reached for (%s, %s, %s)",
			m.maxPerKey, p.EngagementID, p.Tool, p.Target)
	}
	m.mu.Unlock()

	// Build the actual command.
	var cmd *exec.Cmd
	if p.SandboxContainer != "" {
		dockerArgs := []string{
			"exec", "-i",
			"-e", "AUSPEX_ENGAGEMENT_ID=" + p.EngagementID,
			p.SandboxContainer,
			binary,
		}
		dockerArgs = append(dockerArgs, p.ExtraArgs...)
		if p.Target != "" {
			dockerArgs = append(dockerArgs, p.Target)
		}
		cmd = exec.Command("docker", dockerArgs...)
	} else {
		args := append([]string{}, p.ExtraArgs...)
		if p.Target != "" {
			args = append(args, p.Target)
		}
		cmd = exec.Command(binary, args...)
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("session.Open: stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("session.Open: stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, fmt.Errorf("session.Open: stderr pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("session.Open: start %s: %w", binary, err)
	}

	idBuf := make([]byte, 8)
	if _, err := rand.Read(idBuf); err != nil {
		// Fall back to time-based ID; rand failure is exceedingly rare.
		idBuf = []byte(fmt.Sprintf("%016x", time.Now().UnixNano()))
	}

	now := time.Now().UTC()
	sess := &Session{
		ID:               hex.EncodeToString(idBuf),
		Tool:             p.Tool,
		Target:           p.Target,
		EngagementID:     p.EngagementID,
		SandboxContainer: p.SandboxContainer,
		CreatedAt:        now,
		LastUsedAt:       now,
		cmd:              cmd,
		stdin:            stdin,
		stdout:           stdout,
		stderr:           stderr,
		promptRe:         p.PromptRegex,
		bytes:            make(chan readResult, 256),
		stop:             make(chan struct{}),
	}

	// Spawn a single reader goroutine for the lifetime of the
	// session. Centralizing the read here prevents concurrent
	// reads on the bufio.Reader if multiple readUntilPrompt
	// invocations overlap (which can happen if Open's
	// readUntilPrompt times out and Send is called later).
	reader := bufio.NewReader(stdout)
	go func() {
		defer close(sess.bytes)
		for {
			b, err := reader.ReadByte()
			select {
			case sess.bytes <- readResult{b, err}:
			case <-sess.stop:
				return
			}
			if err != nil {
				return
			}
		}
	}()

	// Drain initial banner + wait for first prompt.
	initCtx, cancel := context.WithTimeout(ctx, p.InitTimeout)
	defer cancel()
	if _, err := readUntilPrompt(initCtx, sess.bytes, sess.promptRe); err != nil {
		// Best-effort cleanup.
		close(sess.stop)
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, fmt.Errorf("session.Open: never saw prompt for %s/%s: %w", p.Tool, p.Target, err)
	}

	m.mu.Lock()
	m.sessions[sess.ID] = sess
	m.mu.Unlock()
	return sess, nil
}

// Get returns the session by ID. Errors if not found / already closed.
func (m *Manager) Get(id string) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return nil, fmt.Errorf("session.Get: %s not found", id)
	}
	if s.closed {
		return nil, fmt.Errorf("session.Get: %s already closed", id)
	}
	return s, nil
}

// SendParams holds Send arguments.
type SendParams struct {
	SessionID string
	Command   string
	// Timeout caps how long to wait for the next prompt after writing.
	// Defaults to 30s.
	Timeout time.Duration
}

// Send writes Command + "\n" to the session's stdin, then reads
// stdout until the next prompt or Timeout. Returns the captured
// output (excluding the prompt itself).
func (m *Manager) Send(ctx context.Context, p SendParams) (string, error) {
	if p.SessionID == "" {
		return "", errors.New("session.Send: SessionID required")
	}
	if p.Command == "" {
		return "", errors.New("session.Send: Command required")
	}
	if strings.ContainsAny(p.Command, "\n\r") {
		return "", errors.New("session.Send: Command must not contain newlines")
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	s, err := m.Get(p.SessionID)
	if err != nil {
		return "", err
	}

	if _, err := s.stdin.Write([]byte(p.Command + "\n")); err != nil {
		return "", fmt.Errorf("session.Send: stdin write: %w", err)
	}

	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := readUntilPrompt(rctx, s.bytes, s.promptRe)
	if err != nil {
		return out, fmt.Errorf("session.Send: read until prompt: %w", err)
	}

	m.mu.Lock()
	s.LastUsedAt = time.Now().UTC()
	m.mu.Unlock()
	return out, nil
}

// Close terminates a session and removes it from the manager.
// Idempotent -- multiple Close calls return the first error.
func (m *Manager) Close(id string) error {
	m.mu.Lock()
	s, ok := m.sessions[id]
	if !ok {
		m.mu.Unlock()
		return nil
	}
	delete(m.sessions, id)
	m.mu.Unlock()
	return s.closeInternal()
}

// CloseAll closes every live session. Useful for auspex-control
// shutdown so docker exec subprocesses don't leak.
func (m *Manager) CloseAll() {
	m.mu.Lock()
	all := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		all = append(all, s)
	}
	m.sessions = make(map[string]*Session)
	m.mu.Unlock()
	for _, s := range all {
		_ = s.closeInternal()
	}
}

// List returns a snapshot of live sessions. Useful for diagnostics.
func (m *Manager) List() []SessionInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]SessionInfo, 0, len(m.sessions))
	for _, s := range m.sessions {
		out = append(out, SessionInfo{
			ID:               s.ID,
			Tool:             s.Tool,
			Target:           s.Target,
			EngagementID:     s.EngagementID,
			SandboxContainer: s.SandboxContainer,
			CreatedAt:        s.CreatedAt,
			LastUsedAt:       s.LastUsedAt,
		})
	}
	return out
}

// ReapIdle closes sessions whose LastUsedAt is older than ttl.
// Returns the IDs that were closed.
func (m *Manager) ReapIdle() []string {
	cutoff := time.Now().UTC().Add(-m.ttl)
	m.mu.Lock()
	var stale []*Session
	for _, s := range m.sessions {
		if s.LastUsedAt.Before(cutoff) {
			stale = append(stale, s)
		}
	}
	for _, s := range stale {
		delete(m.sessions, s.ID)
	}
	m.mu.Unlock()

	closedIDs := make([]string, 0, len(stale))
	for _, s := range stale {
		_ = s.closeInternal()
		closedIDs = append(closedIDs, s.ID)
	}
	return closedIDs
}

// SetTTL adjusts the idle reap threshold. Test-only convenience.
func (m *Manager) SetTTL(d time.Duration) { m.ttl = d }

// SessionInfo is the public view of a live session.
type SessionInfo struct {
	ID               string
	Tool             string
	Target           string
	EngagementID     string
	SandboxContainer string
	CreatedAt        time.Time
	LastUsedAt       time.Time
}

func (s *Session) closeInternal() error {
	s.closeOnce.Do(func() {
		s.closed = true
		// Signal reader goroutine to stop, close stdin so child
		// sees EOF and exits cleanly.
		select {
		case <-s.stop:
			// already closed -- defensive
		default:
			close(s.stop)
		}
		_ = s.stdin.Close()
		// Give the child a moment to exit gracefully.
		done := make(chan error, 1)
		go func() { done <- s.cmd.Wait() }()
		select {
		case s.closeErr = <-done:
		case <-time.After(3 * time.Second):
			// Hard kill if graceful exit doesn't happen.
			if s.cmd.Process != nil {
				_ = s.cmd.Process.Kill()
			}
			s.closeErr = <-done
		}
		_ = s.stdout.Close()
		_ = s.stderr.Close()
	})
	return s.closeErr
}

// readUntilPrompt reads from r until the prompt regex matches at the
// end of the accumulated buffer, or the context expires. Returns the
// captured output WITHOUT the prompt itself, so callers see just the
// command's response. Reads byte-by-byte to keep latency low and to
// detect prompts that don't end in newline (gdb's `(gdb) ` for
// example is followed by stdin read, no flush).
//
// Heads up: a malicious target could embed the prompt string in its
// own output to confuse the parser. For trusted CTF sandbox tools
// (gdb, r2, nc to a controlled victim) this is acceptable. For
// untrusted RPC over nc the agent should set a tight Timeout and
// validate captured content against the expected shape.
func readUntilPrompt(ctx context.Context, ch <-chan readResult, prompt *regexp.Regexp) (string, error) {
	const maxBuf = 256 * 1024
	var buf strings.Builder

	for {
		select {
		case <-ctx.Done():
			return buf.String(), ctx.Err()
		case res, ok := <-ch:
			if !ok {
				// Reader goroutine exited (session closed); return
				// whatever we have with EOF semantics.
				return buf.String(), io.EOF
			}
			if res.err != nil {
				return buf.String(), res.err
			}
			buf.WriteByte(res.b)
			if buf.Len() > maxBuf {
				return buf.String(), fmt.Errorf("readUntilPrompt: buffer cap %d exceeded", maxBuf)
			}
			// Cheap pre-filter: prompts almost always end in a known
			// trailing char (`)`, `>`, `$`, `#`, ` `). Only run the
			// regex when the last byte is plausibly a prompt
			// terminator.
			switch res.b {
			case ' ', '>', '$', '#', ')':
				// fall through to regex match below
			default:
				continue
			}
			s := buf.String()
			loc := prompt.FindStringIndex(s)
			if loc != nil && loc[1] == len(s) {
				// Prompt found at end of buffer. Strip it from output.
				return s[:loc[0]], nil
			}
		}
	}
}
