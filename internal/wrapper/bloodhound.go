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

// BloodhoundWrapper runs the BloodHound-Python collector
// (`bloodhound-python` / `bloodhound.py`) against an engagement-
// scoped Active Directory environment to capture ACL / Group /
// Trust / Object data for offline ingestion into BloodHound CE
// (neo4j).
//
// T3 risk tier: credentialed LDAP / SMB enumeration that produces
// high-volume LDAP queries against the DC (canonical BloodHound
// detection signature: a single principal querying every domain
// object via LDAP within a short window).
//
// v1 wrapper scope:
//
//   - Collection methods allowlist:
//       Default, ACL, Group, Container, Trusts, ObjectProps, Session
//     Excludes: LoggedOn (requires admin), LocalGroup (requires admin
//     on each member), All (lumps in admin-required collectors).
//
//   - Output is a per-invocation directory holding the collector's
//     JSON files (one per object class). The wrapper auto-emits one
//     Finding per collected file plus a primary bloodhound_run
//     finding.
//
// What this wrapper does NOT do:
//
//   - NO neo4j ingestion in v1. The JSONs are the artifact.
//   - NO LoggedOn / LocalGroup collection (those require local-admin
//     on each member host -- need a second-operator gate).
//   - NO BloodHound CE / Enterprise REST API calls.
//
// SideEffects: target_traffic (LDAP / SMB queries to DC + members),
// logged_in_target_dc (every query is in DC Security/LDAP logs).
type BloodhoundWrapper struct {
	// BinaryPath is the absolute path to the bloodhound-python
	// binary. If empty, resolved via exec.LookPath in this order:
	// bloodhound-python, bloodhound.py, bloodhound. Tests inject
	// a fake binary here.
	BinaryPath string
}

// Name returns the wrapper identifier.
func (BloodhoundWrapper) Name() string { return "bloodhound" }

// Description returns a short summary.
func (BloodhoundWrapper) Description() string {
	return "BloodHound-Python collector (T3) -- AD ACL/Group/Trust/Container/Session enum, JSON output"
}

// RiskTier declares this as credentialed AD enumeration.
func (BloodhoundWrapper) RiskTier() string { return "T3" }

// Category declares this as post_exploitation (credentialed).
func (BloodhoundWrapper) Category() string { return "post_exploitation" }

// BurnClass is high. BloodHound collection produces a canonical
// signature: one principal querying every object via LDAP in a
// short window, easy to detect via LDAP audit logs or netflow.
func (BloodhoundWrapper) BurnClass() string { return "high" }

// SideEffectsDeclared returns the side-effect categories.
func (BloodhoundWrapper) SideEffectsDeclared() []string {
	return []string{
		"target_traffic",
		"logged_in_target_dc",
		"logged_in_target_smb_logs",
	}
}

// bloodhoundCollectionAllowlist is the v1 set of -c values
// allowed. Excludes admin-required collectors (LoggedOn, LocalGroup)
// and the All shortcut.
var bloodhoundCollectionAllowlist = map[string]bool{
	"Default":     true,
	"ACL":         true,
	"Group":       true,
	"Container":   true,
	"Trusts":      true,
	"ObjectProps": true,
	"Session":     true,
}

var bloodhoundDomainPattern = regexp.MustCompile(`^[A-Za-z0-9._\-]+$`)
var bloodhoundUsernamePattern = regexp.MustCompile(`^[A-Za-z0-9._\-@$]+$`)
var bloodhoundHostPattern = regexp.MustCompile(`^[A-Za-z0-9._\-]+$`)
var bloodhoundHashPattern = regexp.MustCompile(`^[a-fA-F0-9]{32}(:[a-fA-F0-9]{32})?$`)
var bloodhoundCredMetacharRejects = []string{"`", "$(", "${", "&&", "||", ">", "<", "\n", "\r", ";"}

// Validate inspects Invocation params.
func (w BloodhoundWrapper) Validate(inv Invocation) error {
	if inv.Target == "" {
		return errors.New("bloodhound: target required (DC FQDN or IP)")
	}
	if !bloodhoundHostPattern.MatchString(inv.Target) {
		return fmt.Errorf("bloodhound: target %q contains rejected characters", inv.Target)
	}

	domainV, ok := inv.Params["domain"]
	if !ok {
		return errors.New("bloodhound: params.domain required")
	}
	domain, err := stringParam(domainV)
	if err != nil {
		return fmt.Errorf("bloodhound: domain: %w", err)
	}
	if !bloodhoundDomainPattern.MatchString(domain) {
		return fmt.Errorf("bloodhound: domain %q contains rejected characters", domain)
	}

	usernameV, ok := inv.Params["username"]
	if !ok {
		return errors.New("bloodhound: params.username required")
	}
	username, err := stringParam(usernameV)
	if err != nil {
		return fmt.Errorf("bloodhound: username: %w", err)
	}
	if !bloodhoundUsernamePattern.MatchString(username) {
		return fmt.Errorf("bloodhound: username %q contains rejected characters", username)
	}

	hasPwd := false
	hasHash := false
	if v, ok := inv.Params["password"]; ok {
		s, err := stringParam(v)
		if err != nil {
			return fmt.Errorf("bloodhound: password: %w", err)
		}
		if s != "" {
			for _, bad := range bloodhoundCredMetacharRejects {
				if strings.Contains(s, bad) {
					return fmt.Errorf("bloodhound: password contains rejected sequence %q", bad)
				}
			}
			hasPwd = true
		}
	}
	if v, ok := inv.Params["ntlm_hash"]; ok {
		s, err := stringParam(v)
		if err != nil {
			return fmt.Errorf("bloodhound: ntlm_hash: %w", err)
		}
		if s != "" {
			if !bloodhoundHashPattern.MatchString(s) {
				return fmt.Errorf("bloodhound: ntlm_hash %q malformed", s)
			}
			hasHash = true
		}
	}
	if !hasPwd && !hasHash {
		return errors.New("bloodhound: params.password or params.ntlm_hash required")
	}

	// Collection methods (-c). Default if missing.
	methods, err := w.parseMethods(inv.Params)
	if err != nil {
		return fmt.Errorf("bloodhound: collection_methods: %w", err)
	}
	if len(methods) == 0 {
		methods = []string{"Default"}
	}
	for _, m := range methods {
		if !bloodhoundCollectionAllowlist[m] {
			return fmt.Errorf("bloodhound: collection method %q not in allowlist", m)
		}
	}

	if v, ok := inv.Params["nameserver"]; ok {
		s, err := stringParam(v)
		if err != nil {
			return fmt.Errorf("bloodhound: nameserver: %w", err)
		}
		if s != "" && !bloodhoundHostPattern.MatchString(s) {
			return fmt.Errorf("bloodhound: nameserver %q contains rejected characters", s)
		}
	}
	if v, ok := inv.Params["timeout_sec"]; ok {
		if _, err := paramToInt(v); err != nil {
			return fmt.Errorf("bloodhound: timeout_sec: %w", err)
		}
	}
	return nil
}

// parseMethods extracts the collection_methods list.
func (w BloodhoundWrapper) parseMethods(params map[string]any) ([]string, error) {
	v, ok := params["collection_methods"]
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
				return nil, fmt.Errorf("collection_methods[%d] not a string (got %T)", i, e)
			}
			out = append(out, s)
		}
		return out, nil
	case string:
		// Accept a single CSV string too.
		out := []string{}
		for _, m := range strings.Split(arr, ",") {
			if m = strings.TrimSpace(m); m != "" {
				out = append(out, m)
			}
		}
		return out, nil
	case nil:
		return nil, nil
	default:
		return nil, fmt.Errorf("collection_methods must be []string or string (got %T)", v)
	}
}

// bloodhoundIntelPatterns extract structured signal from
// bloodhound-python stdout (which is sparse -- mostly progress logs).
// The real signal is in the JSON output files, parsed by Execute.
var bloodhoundIntelPatterns = []struct {
	kind  string
	title string
	re    *regexp.Regexp
}{
	{
		kind:  "bloodhound_objects_collected",
		title: "BloodHound collector progress count",
		// Matches lines like:
		//   INFO: Collected 1234 users
		//   INFO: Collected 56 groups
		re: regexp.MustCompile(`INFO: Collected (\d+) (users|groups|computers|gpos|ous|domains|containers|trusts)`),
	},
	{
		kind:  "bloodhound_dc_reached",
		title: "BloodHound contacted DC",
		re:    regexp.MustCompile(`Connected to (?:ldap|LDAP)://([^\s/]+)`),
	},
}

// Execute runs bloodhound-python and parses its output.
func (w BloodhoundWrapper) Execute(ctx context.Context, inv Invocation) (*Output, error) {
	if err := w.Validate(inv); err != nil {
		return nil, err
	}

	methods, _ := w.parseMethods(inv.Params)
	if len(methods) == 0 {
		methods = []string{"Default"}
	}

	bin := w.BinaryPath
	if bin == "" {
		for _, candidate := range []string{"bloodhound-python", "bloodhound.py", "bloodhound"} {
			if p, err := exec.LookPath(candidate); err == nil {
				bin = p
				break
			}
		}
		if bin == "" {
			return nil, errors.New("bloodhound: binary not found on PATH (tried bloodhound-python, bloodhound.py, bloodhound)")
		}
	} else if _, err := os.Stat(bin); err != nil {
		return nil, fmt.Errorf("bloodhound: pinned binary %q not accessible: %w", bin, err)
	}

	outputDir := inv.EvidenceDir
	if outputDir == "" {
		outputDir = filepath.Join(os.TempDir(), "auspex-bloodhound", inv.EngagementID, inv.InvocationID)
	}
	if err := os.MkdirAll(outputDir, 0o700); err != nil {
		return nil, fmt.Errorf("bloodhound: mkdir output: %w", err)
	}

	args := w.buildArgs(inv, methods, outputDir)

	timeout := inv.Timeout
	if timeout <= 0 {
		if v, ok := inv.Params["timeout_sec"]; ok {
			if n, err := paramToInt(v); err == nil && n > 0 {
				timeout = time.Duration(n) * time.Second
			}
		}
	}
	if timeout <= 0 {
		timeout = 300 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	startedAt := time.Now().UTC()
	cmd := exec.CommandContext(cctx, bin, args...)
	cmd.Dir = outputDir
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
			return nil, fmt.Errorf("bloodhound: %w", runErr)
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

	// Walk outputDir for *.json files (bloodhound-python emits
	// 20XXXXXX_users.json, _groups.json, _computers.json, etc).
	jsonFiles, _ := filepath.Glob(filepath.Join(outputDir, "*.json"))
	jsonZips, _ := filepath.Glob(filepath.Join(outputDir, "*.zip"))

	primary := Finding{
		Kind:          "bloodhound_run",
		Asset:         inv.Target,
		Severity:      "info",
		Title:         "bloodhound collection [" + strings.Join(methods, ",") + "] against " + inv.Target,
		EvidenceClass: EvidenceObserved,
		Detail: map[string]any{
			"target":             inv.Target,
			"collection_methods": methods,
			"args":               args,
			"exit_code":          exitCode,
			"duration_ms":        out.Duration.Milliseconds(),
			"output_dir":         outputDir,
			"json_files":         jsonFiles,
			"zip_files":          jsonZips,
			"stdout_preview":     firstChars(stdoutBytes, 4000),
			"stdout_bytes":       len(stdout.Bytes()),
			"stdout_truncated":   stdoutTrunc,
			"stderr_bytes":       len(stderr.Bytes()),
			"stderr_truncated":   stderrTrunc,
		},
	}
	out.Findings = []Finding{primary}

	// Write log evidence files.
	if len(stdoutBytes) > 0 {
		_ = os.WriteFile(filepath.Join(outputDir, "collector.stdout.log"), stdoutBytes, 0o600)
	}
	if len(stderrBytes) > 0 {
		_ = os.WriteFile(filepath.Join(outputDir, "collector.stderr.log"), stderrBytes, 0o600)
	}

	// Emit one bloodhound_artifact Finding per collected JSON file.
	// These are the actionable handles for downstream BloodHound CE
	// ingestion (operator runs `bloodhound-import <dir>` or imports
	// the zip into BloodHound CE).
	for _, jf := range jsonFiles {
		info, err := os.Stat(jf)
		if err != nil {
			continue
		}
		out.Findings = append(out.Findings, Finding{
			Kind:          "bloodhound_artifact",
			Asset:         filepath.Base(jf),
			Severity:      "info",
			Title:         "BloodHound JSON artifact: " + filepath.Base(jf),
			Description:   "Collected JSON for offline BloodHound CE / neo4j ingestion",
			EvidenceClass: EvidenceObserved,
			Detail: map[string]any{
				"path":  jf,
				"bytes": info.Size(),
			},
		})
	}
	for _, zf := range jsonZips {
		info, err := os.Stat(zf)
		if err != nil {
			continue
		}
		out.Findings = append(out.Findings, Finding{
			Kind:          "bloodhound_artifact",
			Asset:         filepath.Base(zf),
			Severity:      "info",
			Title:         "BloodHound zip artifact: " + filepath.Base(zf),
			Description:   "Collected zip for BloodHound CE ingestion",
			EvidenceClass: EvidenceObserved,
			Detail: map[string]any{
				"path":  zf,
				"bytes": info.Size(),
			},
		})
	}

	// Stdout intel patterns.
	stdoutStr := string(stdoutBytes)
	seen := map[string]bool{}
	for _, p := range bloodhoundIntelPatterns {
		for _, m := range p.re.FindAllStringSubmatch(stdoutStr, -1) {
			value := m[0]
			if len(m) > 1 && m[1] != "" {
				value = m[1]
				if len(m) > 2 && m[2] != "" {
					value = m[1] + " " + m[2]
				}
			}
			key := p.kind + ":" + value
			if seen[key] {
				continue
			}
			seen[key] = true
			out.Findings = append(out.Findings, Finding{
				Kind:          p.kind,
				Asset:         value,
				Severity:      "low",
				Title:         p.title + ": " + value,
				Description:   "bloodhound auto-extracted from collector stdout",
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

// buildArgs constructs bloodhound-python argv.
func (w BloodhoundWrapper) buildArgs(inv Invocation, methods []string, outputDir string) []string {
	domain := stringOr(inv.Params, "domain", "")
	username := stringOr(inv.Params, "username", "")
	password := stringOr(inv.Params, "password", "")
	hash := stringOr(inv.Params, "ntlm_hash", "")
	nameserver := stringOr(inv.Params, "nameserver", "")

	args := []string{"-d", domain, "-u", username, "-dc", inv.Target}
	if password != "" {
		args = append(args, "-p", password)
	}
	if hash != "" {
		args = append(args, "--hashes", "00000000000000000000000000000000:"+hash[len(hash)-32:])
	}
	if nameserver != "" {
		args = append(args, "-ns", nameserver)
	}
	args = append(args, "-c", strings.Join(methods, ","))
	args = append(args, "--zip")
	args = append(args, "-op", filepath.Join(outputDir, "auspex_"))
	return args
}
