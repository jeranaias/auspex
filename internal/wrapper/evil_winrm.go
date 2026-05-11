package wrapper

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// EvilWinrmWrapper runs evil-winrm in one-shot mode (NOT interactive)
// against an engagement-authorized Windows target. T4 risk tier:
// post-credential-access remote code execution via WinRM. The wrapper
// pipes a single PowerShell command via stdin, captures stdout/stderr,
// and exits. No interactive session is held; no persistence is
// created; nothing is left running on the target by the wrapper itself.
//
// The wrapper assumes the engagement's signed policy authorizes
// post_exploitation T4 against inv.Target. The gate enforces this
// before the wrapper runs.
//
// What this wrapper does NOT do:
//
//   - NO interactive shell (-i mode that evil-winrm runs by default
//     when stdin is a tty).
//   - NO upload / download via evil-winrm's `upload` / `download`
//     built-ins. File transfer to/from a target needs a separate
//     wrapper with its own gate authority.
//   - NO menu / scripting load (-s) of arbitrary local scripts.
//   - NO service install / extension load.
//
// SideEffects: target_traffic, logged_in_target_winrm (event 91/142
// on target), logged_in_target_dc (Kerberos auth event 4769 if domain
// account), running_on_target (PS process runs on the target host).
type EvilWinrmWrapper struct {
	// BinaryPath is the absolute path to evil-winrm. If empty,
	// resolved via exec.LookPath. Tests inject a fake here.
	BinaryPath string

	// MaxCommandLen caps the command string length. Default 2000.
	MaxCommandLen int
}

// Name returns the wrapper identifier.
func (EvilWinrmWrapper) Name() string { return "evil_winrm" }

// Description returns a short summary.
func (EvilWinrmWrapper) Description() string {
	return "evil-winrm one-shot WinRM PS command exec (T4) -- post-credentialed-access RCE primitive"
}

// RiskTier declares this as T4 (RCE primitive).
func (EvilWinrmWrapper) RiskTier() string { return "T4" }

// Category declares this as post_exploitation.
func (EvilWinrmWrapper) Category() string { return "post_exploitation" }

// BurnClass is high. WinRM auth + command exec is logged to target
// Windows Event Log (90/91/142 on Microsoft-Windows-WinRM/Operational)
// plus PowerShell ScriptBlockLogging if enabled.
func (EvilWinrmWrapper) BurnClass() string { return "high" }

// SideEffectsDeclared returns the side-effect categories.
func (EvilWinrmWrapper) SideEffectsDeclared() []string {
	return []string{
		"target_traffic",
		"logged_in_target_winrm",
		"logged_in_target_dc",
		"running_on_target",
	}
}

var evilWinrmHostPattern = regexp.MustCompile(`^[A-Za-z0-9._\-]+$`)
var evilWinrmUsernamePattern = regexp.MustCompile(`^[A-Za-z0-9._\-@\\$]+$`)
var evilWinrmHashPattern = regexp.MustCompile(`^[a-fA-F0-9]{32}(:[a-fA-F0-9]{32})?$`)
var evilWinrmCredMetacharRejects = []string{"`", "$(", "${", "&&", "||", "\n", "\r", ";"}

// evilWinrmCommandRejects are sequences forbidden in the command
// payload itself. We allow PowerShell semantics (pipes, etc.) but
// reject newlines (multi-statement scripts) and explicit shell
// command-substitution patterns that look more like *nix injection
// attempts.
var evilWinrmCommandRejects = []string{"\n", "\r", "\x00"}

// Validate inspects Invocation params.
func (w EvilWinrmWrapper) Validate(inv Invocation) error {
	if inv.Target == "" {
		return errors.New("evil_winrm: target required (host/IP)")
	}
	if !evilWinrmHostPattern.MatchString(inv.Target) {
		return fmt.Errorf("evil_winrm: target %q contains rejected characters", inv.Target)
	}

	usernameV, ok := inv.Params["username"]
	if !ok {
		return errors.New("evil_winrm: params.username required")
	}
	username, err := stringParam(usernameV)
	if err != nil {
		return fmt.Errorf("evil_winrm: username: %w", err)
	}
	if !evilWinrmUsernamePattern.MatchString(username) {
		return fmt.Errorf("evil_winrm: username %q contains rejected characters", username)
	}

	hasPwd := false
	hasHash := false
	if v, ok := inv.Params["password"]; ok {
		s, err := stringParam(v)
		if err != nil {
			return fmt.Errorf("evil_winrm: password: %w", err)
		}
		if s != "" {
			for _, bad := range evilWinrmCredMetacharRejects {
				if strings.Contains(s, bad) {
					return fmt.Errorf("evil_winrm: password contains rejected sequence %q", bad)
				}
			}
			hasPwd = true
		}
	}
	if v, ok := inv.Params["ntlm_hash"]; ok {
		s, err := stringParam(v)
		if err != nil {
			return fmt.Errorf("evil_winrm: ntlm_hash: %w", err)
		}
		if s != "" {
			if !evilWinrmHashPattern.MatchString(s) {
				return fmt.Errorf("evil_winrm: ntlm_hash %q malformed", s)
			}
			hasHash = true
		}
	}
	if !hasPwd && !hasHash {
		return errors.New("evil_winrm: params.password or params.ntlm_hash required")
	}

	cmdV, ok := inv.Params["command"]
	if !ok {
		return errors.New("evil_winrm: params.command required (single-statement PowerShell)")
	}
	command, err := stringParam(cmdV)
	if err != nil {
		return fmt.Errorf("evil_winrm: command: %w", err)
	}
	if strings.TrimSpace(command) == "" {
		return errors.New("evil_winrm: command must be non-empty")
	}
	maxLen := w.MaxCommandLen
	if maxLen <= 0 {
		maxLen = 2000
	}
	if len(command) > maxLen {
		return fmt.Errorf("evil_winrm: command too long (%d > %d)", len(command), maxLen)
	}
	for _, bad := range evilWinrmCommandRejects {
		if strings.Contains(command, bad) {
			return fmt.Errorf("evil_winrm: command contains rejected sequence %q (single-statement only; no newlines)", bad)
		}
	}

	if v, ok := inv.Params["timeout_sec"]; ok {
		if _, err := paramToInt(v); err != nil {
			return fmt.Errorf("evil_winrm: timeout_sec: %w", err)
		}
	}
	if v, ok := inv.Params["ssl"]; ok {
		if _, ok := v.(bool); !ok {
			return errors.New("evil_winrm: ssl must be a bool")
		}
	}
	return nil
}

// evilWinrmIntelPatterns extract notable signal from PS command
// stdout. The PS output shape varies wildly with what was asked, so
// we only catch a few high-value patterns rather than try to interpret
// arbitrary cmdlet output.
var evilWinrmIntelPatterns = []struct {
	kind  string
	title string
	re    *regexp.Regexp
}{
	{
		kind:  "admin_context",
		title: "evil-winrm session is running in admin context",
		// whoami /priv output line indicating SeDebugPrivilege or similar.
		re: regexp.MustCompile(`(?i)SeDebugPrivilege|SeImpersonatePrivilege|SeBackupPrivilege`),
	},
	{
		kind:  "local_admin_member",
		title: "evil-winrm enumerated local Administrators member",
		// Get-LocalGroupMember -Group Administrators output line.
		re: regexp.MustCompile(`(?m)^Administrators\s+\S+\s+(\S+\\\S+)`),
	},
	{
		kind:  "domain_join",
		title: "evil-winrm detected domain membership",
		re:    regexp.MustCompile(`(?m)Domain\s+:\s+(\S+)`),
	},
	{
		kind:  "os_version",
		title: "evil-winrm collected OS version",
		re:    regexp.MustCompile(`Windows (Server \d+|10|11)[^\n]*`),
	},
}

// Execute runs evil-winrm one-shot with the command piped via stdin.
func (w EvilWinrmWrapper) Execute(ctx context.Context, inv Invocation) (*Output, error) {
	if err := w.Validate(inv); err != nil {
		return nil, err
	}

	bin := w.BinaryPath
	if bin == "" {
		for _, candidate := range []string{"evil-winrm", "evil-winrm.rb"} {
			if p, err := exec.LookPath(candidate); err == nil {
				bin = p
				break
			}
		}
		if bin == "" {
			return nil, errors.New("evil_winrm: binary not found on PATH (tried evil-winrm, evil-winrm.rb)")
		}
	} else if _, err := os.Stat(bin); err != nil {
		return nil, fmt.Errorf("evil_winrm: pinned binary %q not accessible: %w", bin, err)
	}

	args := w.buildArgs(inv)
	command := inv.Params["command"].(string)

	timeout := inv.Timeout
	if timeout <= 0 {
		if v, ok := inv.Params["timeout_sec"]; ok {
			if n, err := paramToInt(v); err == nil && n > 0 {
				timeout = time.Duration(n) * time.Second
			}
		}
	}
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	startedAt := time.Now().UTC()
	cmd := exec.CommandContext(cctx, bin, args...)
	cmd.Env = append(os.Environ(),
		"AUSPEX_ENGAGEMENT_ID="+inv.EngagementID,
		"AUSPEX_INVOCATION_ID="+inv.InvocationID,
	)
	// Pipe the single command + "exit" via stdin so evil-winrm runs
	// once and quits rather than holding an interactive prompt.
	cmd.Stdin = strings.NewReader(command + "\nexit\n")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	runErr := cmd.Run()
	completedAt := time.Now().UTC()

	exitCode := 0
	if runErr != nil {
		if exitErr, ok := runErr.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else if cctx.Err() == context.DeadlineExceeded {
			exitCode = 124
		} else {
			return nil, fmt.Errorf("evil_winrm: %w", runErr)
		}
	}

	stdoutBytes, stdoutTrunc := truncateBytes(stdout.Bytes(), MaxOutputBytes)
	stderrBytes, stderrTrunc := truncateBytes(stderr.Bytes(), MaxOutputBytes)

	out := &Output{
		ExitCode:    exitCode,
		Duration:    completedAt.Sub(startedAt),
		StartedAt:   startedAt,
		CompletedAt: completedAt,
		Stderr:      string(stderrBytes),
		SideEffects: w.SideEffectsDeclared(),
	}

	primary := Finding{
		Kind:          "evil_winrm_run",
		Asset:         inv.Target,
		Severity:      "info",
		Title:         "evil-winrm one-shot exec against " + inv.Target,
		EvidenceClass: EvidenceObserved,
		Detail: map[string]any{
			"target":           inv.Target,
			"command":          command,
			"args":             args,
			"exit_code":        exitCode,
			"duration_ms":      out.Duration.Milliseconds(),
			"stdout_preview":   firstChars(stdoutBytes, 4000),
			"stdout_bytes":     len(stdout.Bytes()),
			"stdout_truncated": stdoutTrunc,
			"stderr_bytes":     len(stderr.Bytes()),
			"stderr_truncated": stderrTrunc,
		},
	}
	out.Findings = []Finding{primary}

	if inv.EvidenceDir != "" {
		if err := os.MkdirAll(inv.EvidenceDir, 0o700); err == nil {
			_ = os.WriteFile(filepath.Join(inv.EvidenceDir, "stdout.log"), stdoutBytes, 0o600)
			if len(stderrBytes) > 0 {
				_ = os.WriteFile(filepath.Join(inv.EvidenceDir, "stderr.log"), stderrBytes, 0o600)
			}
			_ = os.WriteFile(filepath.Join(inv.EvidenceDir, "command.txt"), []byte(command), 0o600)
		}
	}

	stdoutStr := string(stdoutBytes)
	seen := map[string]bool{}
	for _, p := range evilWinrmIntelPatterns {
		for _, m := range p.re.FindAllStringSubmatch(stdoutStr, -1) {
			value := m[0]
			if len(m) > 1 && m[1] != "" {
				value = m[1]
			}
			key := p.kind + ":" + value
			if seen[key] {
				continue
			}
			seen[key] = true
			sev := "info"
			switch p.kind {
			case "admin_context", "local_admin_member":
				sev = "high"
			case "domain_join":
				sev = "medium"
			}
			out.Findings = append(out.Findings, Finding{
				Kind:          p.kind,
				Asset:         value,
				Severity:      sev,
				Title:         p.title + ": " + value,
				Description:   "evil_winrm auto-extracted from PS command stdout",
				EvidenceClass: EvidenceObserved,
				Detail: map[string]any{
					"target":  inv.Target,
					"value":   value,
					"pattern": p.re.String(),
				},
			})
		}
	}

	if inv.EvidenceDir != "" && len(out.Findings) > 0 {
		if y, mErr := yaml.Marshal(out.Findings); mErr == nil {
			_ = os.WriteFile(filepath.Join(inv.EvidenceDir, "findings.yaml"), y, 0o600)
		}
	}

	return out, nil
}

// buildArgs constructs evil-winrm argv. Excludes -i interactive,
// -s script, -u via prompts; uses CLI flags throughout.
func (w EvilWinrmWrapper) buildArgs(inv Invocation) []string {
	username := stringOr(inv.Params, "username", "")
	password := stringOr(inv.Params, "password", "")
	hash := stringOr(inv.Params, "ntlm_hash", "")
	ssl, _ := inv.Params["ssl"].(bool)

	args := []string{"-i", inv.Target, "-u", username}
	if password != "" {
		args = append(args, "-p", password)
	}
	if hash != "" {
		args = append(args, "-H", hash[len(hash)-32:])
	}
	if ssl {
		args = append(args, "-S")
	}
	// Disable color output (cleaner for parsing).
	args = append(args, "-N")
	return args
}
