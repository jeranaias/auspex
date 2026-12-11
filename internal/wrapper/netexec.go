package wrapper

import (
	"bufio"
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

// NetexecWrapper runs the `netexec` (formerly crackmapexec / nxc)
// credentialed network-enumeration tool against an engagement-
// scoped fleet of hosts. T3 risk tier: authenticated probes against
// AD-joined hosts that produce visible Windows Event Log entries
// and may trigger EDR/IDS rules.
//
// v1 wrapper scope is conservative and recon-leaning. Supported
// protocols: smb, winrm, ldap. Supported actions: auth-check,
// shares, users, groups, pass-policy, loggedon-users, sessions,
// kerberoast (ldap), asreproast (ldap). Arbitrary -M module loading
// and -x command execution are NOT supported in v1 — they cross
// burn-class envelopes that need separate gate authority and a
// second-operator approval.
//
// What this wrapper does NOT do:
//
//   - NO -x / --exec arbitrary command execution.
//   - NO -M / --module loading.
//   - NO --interactive shells.
//   - NO -k Kerberos auth against arbitrary KDCs (we do allow
//     --kerberos for the protocol if the engagement policy
//     authorizes it).
//
// SideEffects: target_traffic (the auth probes), logged_in_target_dc
// (DC will see kerberos / LDAP / SMB auth attempts), and
// logged_in_target_smb_logs (each SMB session logs).
type NetexecWrapper struct {
	// BinaryPath is the absolute path to the netexec binary
	// (alias nxc). If empty, resolved via exec.LookPath at
	// Execute time. Tests inject a fake binary here.
	BinaryPath string

	// MaxTargets caps the number of targets per invocation. Zero
	// defaults to 64. A higher cap risks scope creep -- the gate
	// already enforces each target against the engagement scope,
	// but a per-call cap forces operators to chunk fleets.
	MaxTargets int
}

// Name returns the wrapper identifier.
func (NetexecWrapper) Name() string { return "netexec" }

// Description returns a short summary.
func (NetexecWrapper) Description() string {
	return "netexec (nxc) credentialed AD enumeration -- smb/winrm/ldap auth-check, shares, users, groups, kerberoast (T3)"
}

// RiskTier declares this as credentialed exploitation primitive.
func (NetexecWrapper) RiskTier() string { return "T3" }

// Category declares this as post_exploitation. Even though the
// authentication probes themselves are recon-shaped, they require
// valid credentials (post-credential-access) and produce visible
// auth-log entries on the DC.
func (NetexecWrapper) Category() string { return "post_exploitation" }

// BurnClass declares this as high. Failed auths log to Security
// event 4625 on every probed host; successful auths log 4624;
// Kerberos pre-auth requests log 4768/4769. DC-side detection is
// straightforward for any monitored environment.
func (NetexecWrapper) BurnClass() string { return "high" }

// SideEffectsDeclared returns the side-effect categories.
func (NetexecWrapper) SideEffectsDeclared() []string {
	return []string{
		"target_traffic",
		"logged_in_target_dc",
		"logged_in_target_smb_logs",
	}
}

// netexecProtocols enumerates v1-supported protocols.
var netexecProtocols = map[string]bool{
	"smb":   true,
	"winrm": true,
	"ldap":  true,
}

// netexecActions maps protocol -> allowed actions for v1.
// Adding here without expanding intel extraction is OK; the
// wrapper will still parse generic netexec output, just without
// action-specific intel patterns.
var netexecActions = map[string]map[string]bool{
	"smb": {
		"auth-check":     true,
		"shares":         true,
		"users":          true,
		"groups":         true,
		"pass-policy":    true,
		"loggedon-users": true,
		"sessions":       true,
	},
	"winrm": {
		"auth-check": true,
	},
	"ldap": {
		"auth-check":  true,
		"users":       true,
		"groups":      true,
		"kerberoast":  true,
		"asreproast":  true,
		"pass-policy": true,
	},
}

// netexecActionToFlags maps action -> netexec argv flags.
var netexecActionToFlags = map[string][]string{
	"auth-check":     {},
	"shares":         {"--shares"},
	"users":          {"--users"},
	"groups":         {"--groups"},
	"pass-policy":    {"--pass-pol"},
	"loggedon-users": {"--loggedon-users"},
	"sessions":       {"--sessions"},
	"kerberoast":     {"--kerberoasting", "/tmp/auspex-netexec-kerb.out"},
	"asreproast":     {"--asreproast", "/tmp/auspex-netexec-asrep.out"},
}

// netexecCredMetacharRejects are reject sequences in credential
// fields. Defense in depth even though exec.Command does not pass
// argv through /bin/sh.
var netexecCredMetacharRejects = []string{"`", "$(", "${", "&&", "||", ">", "<", "\n", "\r"}

// netexecHostPattern restricts target tokens to IP or DNS-shaped
// strings. Rejects shell metachars and prevents argv injection via
// crafted host names.
var netexecHostPattern = regexp.MustCompile(`^[A-Za-z0-9._\-:/]+$`)

// netexecUsernamePattern is permissive but excludes obvious shell
// metacharacters.
var netexecUsernamePattern = regexp.MustCompile(`^[A-Za-z0-9._\-@\\$]+$`)

// netexecDomainPattern restricts the --domain flag value.
var netexecDomainPattern = regexp.MustCompile(`^[A-Za-z0-9._\-]+$`)

// netexecNTHashPattern is exactly 32 hex chars (NT hash) or
// LM:NT format.
var netexecNTHashPattern = regexp.MustCompile(`^[a-fA-F0-9]{32}(:[a-fA-F0-9]{32})?$`)

// Validate inspects Invocation params.
func (w NetexecWrapper) Validate(inv Invocation) error {
	if inv.Target == "" {
		return errors.New("netexec: target required (use first host as canonical target)")
	}

	protoV, ok := inv.Params["protocol"]
	if !ok {
		return errors.New("netexec: params.protocol required (smb|winrm|ldap)")
	}
	proto, err := stringParam(protoV)
	if err != nil {
		return fmt.Errorf("netexec: protocol: %w", err)
	}
	if !netexecProtocols[proto] {
		return fmt.Errorf("netexec: protocol %q not in {smb, winrm, ldap}", proto)
	}

	actionV, ok := inv.Params["action"]
	if !ok {
		return errors.New("netexec: params.action required")
	}
	action, err := stringParam(actionV)
	if err != nil {
		return fmt.Errorf("netexec: action: %w", err)
	}
	if !netexecActions[proto][action] {
		return fmt.Errorf("netexec: action %q not allowed for protocol %q", action, proto)
	}

	targets, err := w.parseTargets(inv.Params)
	if err != nil {
		return fmt.Errorf("netexec: targets: %w", err)
	}
	if len(targets) == 0 {
		return errors.New("netexec: params.targets required (non-empty list)")
	}
	maxT := w.MaxTargets
	if maxT <= 0 {
		maxT = 64
	}
	if len(targets) > maxT {
		return fmt.Errorf("netexec: too many targets (%d > %d)", len(targets), maxT)
	}
	for i, t := range targets {
		if !netexecHostPattern.MatchString(t) {
			return fmt.Errorf("netexec: targets[%d] %q contains rejected characters", i, t)
		}
	}

	// inv.Target must equal one of the targets list entries. Gate
	// enforces engagement scope on inv.Target; if operators pass a
	// targets list, the canonical scope-check target must be a
	// member.
	matched := false
	for _, t := range targets {
		if t == inv.Target {
			matched = true
			break
		}
	}
	if !matched {
		return fmt.Errorf("netexec: inv.Target %q must appear in params.targets", inv.Target)
	}

	if v, ok := inv.Params["username"]; ok {
		s, err := stringParam(v)
		if err != nil {
			return fmt.Errorf("netexec: username: %w", err)
		}
		if s != "" && !netexecUsernamePattern.MatchString(s) {
			return fmt.Errorf("netexec: username %q contains rejected characters", s)
		}
	}
	if v, ok := inv.Params["password"]; ok {
		s, err := stringParam(v)
		if err != nil {
			return fmt.Errorf("netexec: password: %w", err)
		}
		for _, bad := range netexecCredMetacharRejects {
			if strings.Contains(s, bad) {
				return fmt.Errorf("netexec: password contains rejected sequence %q", bad)
			}
		}
	}
	if v, ok := inv.Params["ntlm_hash"]; ok {
		s, err := stringParam(v)
		if err != nil {
			return fmt.Errorf("netexec: ntlm_hash: %w", err)
		}
		if s != "" && !netexecNTHashPattern.MatchString(s) {
			return fmt.Errorf("netexec: ntlm_hash %q malformed (expect 32 hex or LM:NT)", s)
		}
	}
	if v, ok := inv.Params["domain"]; ok {
		s, err := stringParam(v)
		if err != nil {
			return fmt.Errorf("netexec: domain: %w", err)
		}
		if s != "" && !netexecDomainPattern.MatchString(s) {
			return fmt.Errorf("netexec: domain %q contains rejected characters", s)
		}
	}
	if v, ok := inv.Params["timeout_sec"]; ok {
		if _, err := paramToInt(v); err != nil {
			return fmt.Errorf("netexec: timeout_sec: %w", err)
		}
	}
	return nil
}

// netexecIntelPatterns extract structured signal from netexec
// stdout. Each unique match becomes a discrete Finding so the
// Strategist sees labeled facts rather than re-parsing raw output.
var netexecIntelPatterns = []struct {
	kind  string
	title string
	re    *regexp.Regexp
}{
	{
		kind:  "valid_credential",
		title: "Netexec verified credential against target",
		// Matches lines like:
		//   SMB    10.20.0.10     445   DC01     [+] EXAMPLE\\alice:Password1
		re: regexp.MustCompile(`\[\+\]\s+([A-Za-z0-9._\-]+)\\(\S+):(\S+)\s*(?:\(Pwn3d!\)|\(admin\))?`),
	},
	{
		kind:  "admin_session",
		title: "Netexec confirmed local-admin via credential",
		re:    regexp.MustCompile(`\(Pwn3d!\)|\(admin\)`),
	},
	{
		kind:  "share_writable",
		title: "Netexec found writable SMB share",
		re:    regexp.MustCompile(`(?m)^\S+\s+\S+\s+\d+\s+\S+\s+(\S+)\s+(?:READ,?\s*)?WRITE`),
	},
	{
		kind: "share_readable",
		// READ followed by whitespace (not a comma) so we exclude
		// READ,WRITE entries (those emit share_writable).
		// Go's RE2 has no lookahead -- this avoids `(?!`.
		title: "Netexec found readable SMB share",
		re:    regexp.MustCompile(`(?m)^\S+\s+\S+\s+\d+\s+\S+\s+(\S+)\s+READ\s`),
	},
	{
		kind:  "domain_user",
		title: "Netexec enumerated domain user",
		// Matches --users output lines.
		re: regexp.MustCompile(`(?m)^[A-Z]+\s+\S+\s+\d+\s+\S+\s+\S+\\(\S+)\s+`),
	},
	{
		kind:  "pass_policy_min_len",
		title: "Netexec extracted MinPasswordLength",
		re:    regexp.MustCompile(`(?i)Minimum password length:\s*(\d+)`),
	},
	{
		kind: "kerberoast_hash",
		// Match the hashcat / john prefix and capture greedily until
		// whitespace -- the body shape varies between hashcat and john
		// formats (trailing `*` separator differs).
		title: "Netexec captured Kerberos TGS hash (kerberoast)",
		re:    regexp.MustCompile(`\$krb5tgs\$23\$\S+`),
	},
	{
		kind:  "asreproast_hash",
		title: "Netexec captured Kerberos AS-REP hash (asreproast)",
		re:    regexp.MustCompile(`\$krb5asrep\$23\$\S+`),
	},
	{
		kind:  "smb_signing_disabled",
		title: "Netexec found SMB signing disabled on host",
		re:    regexp.MustCompile(`signing:False`),
	},
}

// Execute runs netexec with the constructed argv inside the per-
// engagement evidence dir (if set) and parses output.
func (w NetexecWrapper) Execute(ctx context.Context, inv Invocation) (*Output, error) {
	if err := w.Validate(inv); err != nil {
		return nil, err
	}

	proto := inv.Params["protocol"].(string)
	action := inv.Params["action"].(string)
	targets, _ := w.parseTargets(inv.Params)

	args := w.buildArgs(proto, action, inv.Params, targets)

	bin := w.BinaryPath
	if bin == "" {
		// Try `netexec` then `nxc` (the binary was renamed).
		for _, candidate := range []string{"netexec", "nxc"} {
			if p, err := exec.LookPath(candidate); err == nil {
				bin = p
				break
			}
		}
		if bin == "" {
			return nil, errors.New("netexec: binary not found on PATH (tried netexec, nxc)")
		}
	} else if _, err := os.Stat(bin); err != nil {
		return nil, fmt.Errorf("netexec: pinned binary %q not accessible: %w", bin, err)
	}

	timeout := inv.Timeout
	if timeout <= 0 {
		if v, ok := inv.Params["timeout_sec"]; ok {
			if n, err := paramToInt(v); err == nil && n > 0 {
				timeout = time.Duration(n) * time.Second
			}
		}
	}
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	startedAt := time.Now().UTC()
	cmd := exec.CommandContext(cctx, bin, args...)
	cmd.Env = append(os.Environ(),
		"AUSPEX_ENGAGEMENT_ID="+inv.EngagementID,
		"AUSPEX_INVOCATION_ID="+inv.InvocationID,
	)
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
			return nil, fmt.Errorf("netexec: %w", runErr)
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

	// Primary finding: the invocation itself.
	primary := Finding{
		Kind:          "netexec_run",
		Asset:         inv.Target,
		Severity:      "info",
		Title:         "netexec " + proto + " " + action + " against " + strings.Join(targets, ","),
		EvidenceClass: EvidenceObserved,
		Detail: map[string]any{
			"protocol":         proto,
			"action":           action,
			"targets":          targets,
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

	// Persist evidence files.
	if inv.EvidenceDir != "" {
		if err := os.MkdirAll(inv.EvidenceDir, 0o700); err == nil {
			_ = os.WriteFile(filepath.Join(inv.EvidenceDir, "stdout.log"), stdoutBytes, 0o600)
			if len(stderrBytes) > 0 {
				_ = os.WriteFile(filepath.Join(inv.EvidenceDir, "stderr.log"), stderrBytes, 0o600)
			}
		}
	}

	// Intel extraction over stdout. Deduped per (kind,value).
	seen := map[string]bool{}
	scanner := bufio.NewScanner(bytes.NewReader(stdoutBytes))
	scanner.Buffer(make([]byte, 0, 64*1024), MaxOutputBytes)
	// We scan whole-buffer matches for kerberoast / asreproast (they span lines)
	// and per-line matches for the simpler patterns below.
	_ = scanner // single-pass below over the byte slice
	stdoutStr := string(stdoutBytes)

	for _, p := range netexecIntelPatterns {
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
			detail := map[string]any{
				"protocol": proto,
				"action":   action,
				"value":    value,
				"pattern":  p.re.String(),
			}
			// Per-kind enrichment: surface the SPECIFIC captured
			// values the downstream strategist needs to ground its
			// next call. v0.4.22 state-passing (orchestrator.go
			// renderPriorStateForExecutor) reads exactly these
			// detail keys; without them the captured cred / hash
			// is invisible to the next subtask and the strategist
			// reverts to guessing.
			// Asset defaults to the regex value, but per-kind
			// overrides below produce a more state-passing-useful
			// asset string (e.g., user@domain for credentials).
			asset := value
			switch p.kind {
			case "valid_credential":
				// Pattern: `\[\+\]\s+([domain])\\(\S+):(\S+)` →
				// m[1]=domain, m[2]=username, m[3]=password.
				if len(m) >= 4 {
					detail["domain"] = m[1]
					detail["username"] = m[2]
					detail["password"] = m[3]
					asset = m[2] + "@" + m[1] // user@domain
					if v, ok := inv.Params["username"]; ok {
						if s, _ := v.(string); s != "" && s != m[2] {
							detail["param_username"] = s
						}
					}
				}
			case "kerberoast_hash", "asreproast_hash":
				detail["hash"] = value
				if u := extractHashUser(value); u != "" {
					detail["username"] = u
					asset = u // user the hash is for, not the hash blob
				}
			}
			out.Findings = append(out.Findings, Finding{
				Kind:          p.kind,
				Asset:         asset,
				Severity:      severityFor(p.kind),
				Title:         p.title + ": " + asset,
				Description:   "netexec auto-extracted from " + proto + " " + action + " output",
				EvidenceClass: EvidenceObserved,
				Detail:        detail,
			})
		}
	}

	// Write findings.yaml to evidence dir.
	if inv.EvidenceDir != "" && len(out.Findings) > 0 {
		if y, mErr := yaml.Marshal(out.Findings); mErr == nil {
			_ = os.WriteFile(filepath.Join(inv.EvidenceDir, "findings.yaml"), y, 0o600)
		}
	}

	return out, nil
}

// buildArgs constructs netexec argv from the validated params.
func (w NetexecWrapper) buildArgs(proto, action string, params map[string]any, targets []string) []string {
	args := []string{proto}
	args = append(args, targets...)

	if v, ok := params["username"]; ok {
		if s, _ := v.(string); s != "" {
			args = append(args, "-u", s)
		}
	}
	if v, ok := params["password"]; ok {
		if s, _ := v.(string); s != "" {
			args = append(args, "-p", s)
		}
	}
	if v, ok := params["ntlm_hash"]; ok {
		if s, _ := v.(string); s != "" {
			args = append(args, "-H", s)
		}
	}
	if v, ok := params["domain"]; ok {
		if s, _ := v.(string); s != "" {
			args = append(args, "-d", s)
		}
	}
	if v, ok := params["kerberos"]; ok {
		if b, _ := v.(bool); b {
			args = append(args, "-k")
		}
	}
	if v, ok := params["local_auth"]; ok && proto == "smb" {
		if b, _ := v.(bool); b {
			args = append(args, "--local-auth")
		}
	}
	args = append(args, netexecActionToFlags[action]...)
	return args
}

// parseTargets extracts the targets list from params.
func (w NetexecWrapper) parseTargets(params map[string]any) ([]string, error) {
	v, ok := params["targets"]
	if !ok {
		return nil, nil
	}
	switch arr := v.(type) {
	case []string:
		return arr, nil
	case []any:
		out := make([]string, 0, len(arr))
		for i, e := range arr {
			s, ok := e.(string)
			if !ok {
				return nil, fmt.Errorf("targets[%d] not a string (got %T)", i, e)
			}
			out = append(out, s)
		}
		return out, nil
	case nil:
		return nil, nil
	default:
		return nil, fmt.Errorf("targets must be []string (got %T)", v)
	}
}

// extractHashUser pulls the principal name out of a $krb5tgs$ /
// $krb5asrep$ hash blob. The hashcat-format string embeds the
// principal as `...$USER@REALM$...` or `...$REALM$USER$...`. Best-
// effort: returns "" if no obvious principal is found.
func extractHashUser(hash string) string {
	if m := hashUserPattern.FindStringSubmatch(hash); len(m) == 2 {
		return m[1]
	}
	return ""
}

var hashUserPattern = regexp.MustCompile(`\$([A-Za-z0-9._\-]+)@[A-Z0-9.\-]+\$`)

// severityFor maps intel kinds to severity levels for findings.
func severityFor(kind string) string {
	switch kind {
	case "admin_session", "kerberoast_hash", "asreproast_hash":
		return "high"
	case "valid_credential", "share_writable", "smb_signing_disabled":
		return "medium"
	case "share_readable", "domain_user", "pass_policy_min_len":
		return "low"
	}
	return "info"
}
